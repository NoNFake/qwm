import os, sys, uuid, json, asyncio, argparse, readline, termios, time, tty
from pathlib import Path

import aiohttp


def _load_dotenv(path: Path = Path(".env")) -> None:
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip("'\""))


_load_dotenv()

from .chat import EFFORT, MODEL, list_models, stream
from .tools import SCHEMAS, run


DEFAULT = "You are qwm, a terse terminal security and coding agent. No emoji, no em dashes."
PROMPT_DIR = Path(__file__).resolve().parents[2] / "prompt"
MAX_ROUNDS = int(os.getenv("QWM_MAX_ROUNDS", "16"))


def _load_system() -> str:
    files = (
        sorted(
            (p for p in PROMPT_DIR.iterdir() if p.is_file() and not p.name.startswith(".")),
            key=lambda p: (p.name != "system", p.name),
        )
        if PROMPT_DIR.is_dir()
        else []
    )
    parts = [p.read_text(encoding="utf-8").strip() for p in files]
    sys_text = "\n\n".join(p for p in parts if p) or DEFAULT
    if scope := os.getenv("QWM_SCOPE", "").strip():
        sys_text += f"\n\nAuthorized scope: {scope}"
    return sys_text


SYSTEM = _load_system()


async def confirm(question: str) -> bool:
    return (await asyncio.to_thread(input, f"{question} [y/N] ")).strip().lower() == "y"


def _esc_hits(data: bytes, last: float, now: float) -> tuple[bool, float]:
    """Two bare Esc bytes within 1s stop the turn; arrows carry '[' or 'O' after Esc."""
    for i, b in enumerate(data):
        if b != 0x1b or data[i + 1:i + 2] in (b"[", b"O"):
            continue
        if last and now - last <= 1.0:
            return True, now
        last = now
    return False, last


async def turn(
    session,
    messages,
    sid,
    model,
    stats: dict,
    confirm_fn=confirm,
) -> None:
    for _ in range(MAX_ROUNDS):
        reply = await stream(session, messages, tools=SCHEMAS, sid=sid, model=model, effort=stats.get("effort"))
        stats["cost"] += (reply.usage or {}).get("opencode", {}).get("allowance", 0)
        print(f"\n\033[2m{reply.line(stats['cost'], stats.get('ctx', 0))}\033[0m")
        if not reply.calls:
            messages.append({"role": "assistant", "content": reply.text})
            return


        messages.append(
            {"role": "assistant", "content": reply.text or None, "tool_calls": reply.calls}
        )


        for call in reply.calls:
            try:
                args = json.loads(call["function"]["arguments"] or "{}")
            except json.JSONDecodeError:
                result = "error: invalid JSON arguments"
            else:
                result = await run(call["function"]["name"], args, confirm_fn)
            shown = result.splitlines()[0] if call["function"]["name"] == "bash" and result else result[:300]
            print(f"\033[2m  [{call['function']['name']}] {shown}\033[0m")
            messages.append(
                {"role": "tool", "tool_call_id": call["id"], "content": result}
            )
    print(f"\n[stop: {MAX_ROUNDS} tool rounds]")




SESSIONS_DIR = Path.cwd() / ".qwm" / "sessions"
COMMANDS = {
    "/models": "list models with AA score, price, ctx",
    "/model": "show or switch model (<n|name>)",
    "/effort": "set reasoning effort (low|medium|high|xhigh|max|off)",
    "/sessions": "list saved sessions",
    "/session": "load saved session (<n|id>)",
    "/auto": "toggle auto-approve for tools",
    "/clear": "start fresh session",
    "/exit": "quit",
    "/q": "quit",
}


def _setup_readline() -> None:
    def _complete(text: str, state: int) -> str | None:
        if not text.startswith("/"):
            return None
        matches = [c for c in COMMANDS if c.startswith(text)]
        return matches[state] if state < len(matches) else None

    readline.set_completer_delims(" \t\n")
    readline.set_completer(_complete)
    if getattr(readline, "backend", "") == "editline":
        readline.parse_and_bind("bind ^I rl_complete")
    else:
        readline.parse_and_bind("tab: complete")


def _save_session(sid: str, model: str, messages: list, has_sys: bool, root: Path = SESSIONS_DIR) -> None:
    root.mkdir(parents=True, exist_ok=True)
    body = messages[1:] if has_sys else messages
    (root / f"{sid}.json").write_text(
        json.dumps({"sid": sid, "model": model, "ts": int(time.time()), "messages": body}, ensure_ascii=False),
        encoding="utf-8",
    )


def _list_sessions(root: Path = SESSIONS_DIR) -> list[dict]:
    if not root.is_dir():
        return []
    items = []
    for p in root.glob("*.json"):
        try:
            items.append(json.loads(p.read_text(encoding="utf-8")))
        except ValueError:
            pass
    items.sort(key=lambda s: s.get("ts", 0), reverse=True)
    return items


async def loop(model: str, auto: bool = False, effort: str = EFFORT) -> None:
    _setup_readline()
    base = [{"role": "system", "content": SYSTEM}] if SYSTEM else []
    messages = list(base)
    sid = uuid.uuid4().hex
    stats = {"cost": 0.0, "ctx": 0, "auto": auto, "effort": effort}
    models_cache: list[dict] = []
    sessions_cache: list[dict] = []
    eff_tag = f" ({effort})" if effort and effort != "off" else ""
    print(f"qwm · {model}{eff_tag} · /models /model /effort /sessions /session /auto /clear /exit /q")

    evloop = asyncio.get_running_loop()
    watch = {"fd": None, "on": False, "saved": None, "last": 0.0, "task": None, "stopped": False}
    try:
        watch["fd"] = sys.stdin.fileno() if sys.stdin.isatty() else None
    except (ValueError, OSError):
        watch["fd"] = None

    def _on_key() -> None:
        try:
            data = os.read(watch["fd"], 64)
        except OSError:
            return
        stop, watch["last"] = _esc_hits(data, watch["last"], time.monotonic())
        if stop and watch["task"] and not watch["task"].done():
            watch["stopped"] = True
            watch["task"].cancel()

    def _arm() -> None:
        if watch["fd"] is None or watch["on"]:
            return
        watch["saved"] = termios.tcgetattr(watch["fd"])
        tty.setcbreak(watch["fd"])
        evloop.add_reader(watch["fd"], _on_key)
        watch["on"] = True

    def _pause() -> None:
        if not watch["on"]:
            return
        evloop.remove_reader(watch["fd"])
        if watch["saved"]:
            termios.tcsetattr(watch["fd"], termios.TCSADRAIN, watch["saved"])
        watch["on"] = False

    async def ask(question: str) -> bool:
        if stats["auto"]:
            return True
        _pause()
        try:
            ans = (await asyncio.to_thread(input, f"{question} [y/N/a] ")).strip().lower()
        finally:
            _arm()
        if ans == "a":
            stats["auto"] = True
            return True
        return ans == "y"

    async with aiohttp.ClientSession(trust_env=True) as session:
        while True:
            try:
                text = input("\n> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return

            if not text:
                continue

            if text == "/":
                for cmd, desc in COMMANDS.items():
                    print(f"  {cmd:<10} {desc}")
                continue
            if text in ("/exit", "/q"):
                return
            if text == "/auto":
                stats["auto"] = not stats["auto"]
                print(f"auto: {'on' if stats['auto'] else 'off'}")
                continue
            if text == "/clear":
                messages = list(base)
                sid = uuid.uuid4().hex
                print("cleared")
                continue
            if text == "/sessions":
                sessions_cache = _list_sessions()
                if not sessions_cache:
                    print("no saved sessions")
                for i, s in enumerate(sessions_cache[:20], 1):
                    ts = time.strftime("%m-%d %H:%M", time.localtime(s.get("ts", 0)))
                    msgs = s.get("messages", [])
                    first = next((m.get("content", "") for m in msgs if m.get("role") == "user"), "")
                    print(f"[{i:>2}] {ts} · {s.get('model', '?')} · {len(msgs)} msgs · {first[:40]!r}")
                continue
            if text.startswith("/session "):
                arg = text[9:].strip()
                if not sessions_cache:
                    sessions_cache = _list_sessions()
                picked = (
                    sessions_cache[int(arg) - 1]
                    if arg.isdigit() and 1 <= int(arg) <= len(sessions_cache)
                    else next((s for s in sessions_cache if s.get("sid", "").startswith(arg)), None)
                )
                if not picked:
                    print(f"session not found: {arg}")
                    continue
                sid = picked["sid"]
                model = picked.get("model", model)
                messages = list(base) + picked.get("messages", [])
                print(f"loaded {sid[:8]} · {model} · {len(picked.get('messages', []))} msgs")
                continue
            if text == "/models" or text.startswith("/models "):
                flt = text[7:].strip().lower()
                models_cache = await list_models(session)
                shown = [m for m in models_cache if flt in m["id"].lower()] if flt else models_cache
                for i, m in enumerate(shown, 1):
                    mark = "*" if m["id"] == model else " "
                    aa = f"AA {m['aa']:>4.1f}" if m["aa"] is not None else "AA   - "
                    pin = f"${m['in']:.2f}" if m["in"] is not None else "  -  "
                    pout = f"${m['out']:.2f}" if m["out"] is not None else "  -  "
                    ctx = f"{m['ctx'] // 1000}k" if m["ctx"] else "-"
                    print(f"[{i:>3}]{mark} {m['id']:<30} {aa}  {pin}/{pout}  ctx {ctx}")
                if flt:
                    models_cache = shown
                continue
            if text == "/effort":
                m = next((x for x in models_cache if x["id"] == model), None)
                sup = f" (supported: {', '.join(m['efforts'])})" if m and m.get("efforts") else ""
                print(f"effort: {stats['effort'] or 'default'}{sup}")
                continue
            if text.startswith("/effort "):
                val = text[8:].strip().lower()
                stats["effort"] = "" if val in ("off", "default") else val
                print(f"effort: {stats['effort'] or 'default'}")
                continue
            if text == "/model":
                print(f"model: {model}")
                continue
            if text.startswith("/model "):
                arg = text[7:].strip()
                if arg.isdigit() and 1 <= int(arg) <= len(models_cache):
                    m = models_cache[int(arg) - 1]
                    model = m["id"]
                    stats["ctx"] = m.get("ctx", 0)
                else:
                    model = arg
                    m = next((x for x in models_cache if x["id"] == model), None)
                    stats["ctx"] = m.get("ctx", 0) if m else 0
                print(f"model: {model}")
                continue
            if text.startswith("/"):
                print(f"unknown command: {text}")
                continue

            mark = len(messages)
            messages.append({"role": "user", "content": text})
            task = asyncio.create_task(turn(session, messages, sid, model, stats, ask))
            watch["task"], watch["stopped"], watch["last"] = task, False, 0.0
            _arm()
            try:
                await task
            except asyncio.CancelledError:
                # re-raised when the outer task was cancelled (real Ctrl-C), not by double Esc
                if asyncio.current_task().cancelling() or not watch["stopped"]:
                    raise
                del messages[mark:]
                print("\n[stopped]")
                readline.set_startup_hook(lambda: (readline.insert_text(text), readline.set_startup_hook()))
            except Exception as e:
                print(f"\n* {e}")
                del messages[mark:]
            else:
                _save_session(sid, model, messages, bool(base))
            finally:
                watch["task"] = None
                _pause()





# MMEMEMEM
def selftest() -> None:
    from .chat import feed, stream
    from .tools import safe


    text, think, calls = [], [], {}
    feed({"choices": [{"delta": {"reasoning_content": "think"}}]}, text, think, calls, lambda *a: None)
    feed({"choices": [{"delta": {"content": "hi"}}]}, text, think, calls, lambda *a: None)
    feed(
        {"choices": [{"delta": {"tool_calls": [
            {"index": 0, "id": "c1", "function": {"name": "bash", "arguments": '{"cmd":'}}
        ]}}]},
        text, think, calls, lambda *a: None,
    )
    feed(
        {"choices": [{"delta": {"tool_calls": [
            {"index": 0, "function": {"arguments": '"ls"}'}}
        ]}}]},
        text, think, calls, lambda *a: None,
    )
    assert "".join(text) == "hi"
    assert "".join(think) == "think"
    assert json.loads(calls[0]["function"]["arguments"]) == {"cmd": "ls"}
    assert safe("README").name == "README"
    try:
        safe("../etc/passwd")
    except ValueError:
        pass
    else:
        raise AssertionError("path escape allowed")
    from .tools import run as run_tool
    out = asyncio.run(run_tool("read_file", {"path": "pyproject.toml", "offset": 1, "limit": 2}, confirm))
    assert out.splitlines()[:1] == ["[project]"]
    from .eval import check_case
    assert check_case({"expect": ["ok"], "forbid": [r"\*\*"]}, "ok", []) == []
    assert check_case({"expect": ["ok"], "forbid": [r"\*\*"]}, "**ok**", []) == ["forbidden:\\*\\*"]
    # double bare Esc within a second stops the turn; arrows and slow pairs do not
    stop, last = _esc_hits(b"\x1b", 0.0, 100.0)
    assert not stop and last == 100.0, (stop, last)
    assert _esc_hits(b"\x1b", last, 100.5)[0]
    assert _esc_hits(b"\x1b\x1b", 0.0, 100.0)[0]
    assert not _esc_hits(b"\x1b", 100.0, 102.0)[0]
    assert not _esc_hits(b"\x1b[A", 0.0, 100.0)[0]

    # stream retries network errors before the first chunk, never after one
    import aiohttp as _aio
    class _Resp:
        status = 200
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        @property
        def content(self):
            async def gen():
                yield b'data: {"choices":[{"delta":{"content":"ok"}}]}\n\n'
                yield b"data: [DONE]\n\n"
            return gen()
    class _Boom(_Resp):
        @property
        def content(self):
            async def gen():
                yield b'data: {"choices":[{"delta":{"content":"x"}}]}\n\n'
                raise _aio.ClientError("mid")
            return gen()
    class _Sess:
        def __init__(self, resp, fails): self.resp, self.fails, self.n = resp, fails, 0
        def post(self, *a, **k):
            self.n += 1
            if self.n <= self.fails:
                raise _aio.ClientError("net")
            return self.resp
    old_key, old_sleep = os.environ.get("QWM_API_KEY"), asyncio.sleep
    os.environ["QWM_API_KEY"] = "x"
    asyncio.sleep = lambda *a, **k: old_sleep(0)
    try:
        s = _Sess(_Resp(), 2)
        r = asyncio.run(stream(s, [{"role": "user", "content": "hi"}], sid="s", emit=lambda *a: None))
        assert s.n == 3 and r.text == "ok", (s.n, r.text)
        s = _Sess(_Boom(), 0)
        try:
            asyncio.run(stream(s, [], sid="s", emit=lambda *a: None))
        except _aio.ClientError:
            pass
        else:
            raise AssertionError("retried after a chunk")
        assert s.n == 1, s.n
    finally:
        asyncio.sleep = old_sleep
        if old_key is None:
            os.environ.pop("QWM_API_KEY", None)
        else:
            os.environ["QWM_API_KEY"] = old_key
    # a failed turn rolls the whole turn back, not just the last message
    import builtins
    from .chat import Reply
    import qwm
    seen: list[list[str]] = []
    queue = [Reply("", [{"id": "c1", "type": "function", "function": {"name": "bash", "arguments": "{}"}}], None, 0.0, 0.0), None]
    async def fake_stream(session, messages, **kw):
        seen.append([m["role"] for m in messages])
        if queue and (r := queue.pop(0)):
            return r
        raise RuntimeError("boom")
    lines = iter(["one", "two", "/exit"])
    old_input, old_stream, old_save = builtins.input, qwm.stream, qwm._save_session
    builtins.input = lambda *_: next(lines)
    qwm.stream, qwm._save_session = fake_stream, lambda *a, **k: None
    try:
        asyncio.run(loop("m"))
    finally:
        builtins.input, qwm.stream, qwm._save_session = old_input, old_stream, old_save
    assert seen[2] == ["system", "user"], seen[2]
    print("selftest ok")




def main() -> None:
    ap = argparse.ArgumentParser(prog="qwm")
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--effort", default=EFFORT)
    ap.add_argument("-y", "--yes", action="store_true")
    ap.add_argument("--eval", nargs="*", metavar="MODELS")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        selftest()
        return
    if args.eval is not None:
        from .eval import run_eval
        raw = " ".join(args.eval).strip("[]")
        models = [m.strip(" ,[]") for m in raw.replace(",", " ").split() if m.strip(" ,[]")] or [args.model]
        asyncio.run(run_eval(SYSTEM, models, args.effort))
        return
    try:
        asyncio.run(loop(args.model, args.yes, args.effort))
    except KeyboardInterrupt:
        pass

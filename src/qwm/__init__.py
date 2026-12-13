import os, re, sys, uuid, json, asyncio, argparse, contextlib, difflib, select, shutil, subprocess, termios, time, tty
from importlib.metadata import PackageNotFoundError, metadata, version as pkg_version
from pathlib import Path

import aiohttp


# Config precedence: real environment > ~/.config/qwm/.env (trusted) > ./.env.
# A workdir .env can come from an untrusted checkout, so it may only set agent
# options; destination keys and proxies are ignored unless the user opts in
# with QWM_TRUST_CWD_ENV=1 outside that file.
_SAFE_CWD_KEYS = {
    "AA_API_KEY", "QWM_API_KEY", "QWM_MODEL", "QWM_EFFORT", "QWM_TEMP",
    "QWM_MAX_TOKENS", "QWM_MAX_ROUNDS", "QWM_BASH_TIMEOUT", "QWM_CONTEXT_LIMIT",
    "QWM_SCOPE", "QWM_RESPONSES", "QWM_STREAM_TIMEOUT", "QWM_STREAM_READ_TIMEOUT",
}
_TRUST_FLAG = "QWM_TRUST_CWD_ENV"
_SKIPPED_CWD: list[tuple[str, str]] = []


def _parse_env(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}
    out: dict[str, str] = {}
    for raw in lines:
        line = raw.removeprefix("export ").strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k.strip():
            out[k.strip()] = v.strip().strip("'\"")
    return out


def _load_env_file(path: Path, trusted: bool) -> None:
    for k, v in _parse_env(path).items():
        if not trusted and k not in _SAFE_CWD_KEYS:
            _SKIPPED_CWD.append((k, v))
            continue
        os.environ.setdefault(k, v)


def _home_config() -> Path:
    if p := os.getenv("QWM_CONFIG", "").strip():
        path = Path(p).expanduser()
    else:
        path = Path(os.getenv("XDG_CONFIG_HOME") or Path.home() / ".config") / "qwm" / ".env"
    # first run: create the config dir so .env and prefs.json have somewhere to live
    with contextlib.suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _save_env(values: dict[str, str]) -> Path:
    """Set keys in the home .env, keep the other lines, and leave the file owner-only."""
    p = _home_config()
    lines = p.read_text(encoding="utf-8").splitlines() if p.is_file() else []
    keep = [line for line in lines if line.split("=", 1)[0].removeprefix("export ").strip() not in values]
    p.write_text("\n".join([*keep, *(f"{k}={v}" for k, v in values.items())]).strip("\n") + "\n", encoding="utf-8")
    with contextlib.suppress(OSError):
        p.chmod(0o600)
    return p


_load_env_file(_home_config(), trusted=True)
_load_env_file(
    Path(".env"),
    trusted=os.getenv(_TRUST_FLAG, "").strip().lower() in ("1", "true", "yes", "on"),
)

from . import chat as _chat
from .chat import EFFORT, MODEL, _conc, _effort, _num_env, _print, list_models, stream
from .tools import DELEGATE, SCHEMAS, run

DEFAULT = "You are qwm, a terse terminal security and coding agent. No emoji, no em dashes."
try:
    VER = pkg_version("qwm")
except PackageNotFoundError:  # a plain source checkout has code but no dist metadata
    VER = "0.0.0"
PROMPT_DIR = next(
    (p for p in (Path(__file__).with_name("prompt"), Path(__file__).resolve().parents[2] / "prompt") if p.is_dir()),
    None,
)
_raw_rounds = os.getenv("QWM_MAX_ROUNDS", "").strip().lower()
MAX_ROUNDS = 0 if _raw_rounds in ("0", "off", "none", "false") else int(_num_env("QWM_MAX_ROUNDS", 16) or 16)  # 0 = no limit
EFFORTS = ("low", "medium", "high", "xhigh", "max")


def _load_system() -> str:
    files = (
        sorted(
            (p for p in PROMPT_DIR.iterdir() if p.is_file() and not p.name.startswith(".")),
            key=lambda p: (p.name != "system", p.name),
        )
        if PROMPT_DIR is not None
        else []
    )
    parts = [p.read_text(encoding="utf-8").strip() for p in files]
    return "\n\n".join(p for p in parts if p) or DEFAULT


def _system(scope: str = "") -> str:
    scope = scope.strip()
    return SYSTEM + (f"\n\nAuthorized scope: {scope}" if scope else "")


def _ignored_env_note() -> str:
    keys: list[str] = []
    for k, v in _SKIPPED_CWD:
        if k == _TRUST_FLAG:
            continue
        if k == "QWM_BASE_URL" and v == _chat.BASE:
            continue
        if os.environ.get(k) == v:
            continue
        keys.append(k)
    if not keys:
        return ""
    unique = ", ".join(dict.fromkeys(keys))
    return (
        f"qwm: ignored {unique} from ./.env (untrusted workdir); "
        f"set {_TRUST_FLAG}=1 in the shell or {_home_config()} to allow"
    )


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


def _typed(data: bytes) -> str:
    """Text typed while a turn runs: printable characters only, nothing from an escape sequence."""
    return "" if b"\x1b" in data else "".join(c for c in data.decode("utf-8", "ignore") if c.isprintable())


def _full_context(e: Exception) -> bool:
    """True when the error says the history does not fit the model's context window."""
    return any(
        w in str(e).lower()
        for w in ("context length", "context_length", "context window", "maximum context", "too long", "too many tokens")
    )


def _drop_oldest(messages: list[dict]) -> int:
    """Drop the oldest half of the user turns, keep the system messages; return how many messages went.

    The cut is at a user message, so no tool result is left without the call that made it.
    """
    users = [i for i, m in enumerate(messages) if m.get("role") == "user"]
    cut = users[-max(1, len(users) // 2)] if users else 0
    head = [m for m in messages[:cut] if m.get("role") == "system"]
    if cut == len(head):
        return 0
    messages[:] = head + messages[cut:]
    return cut - len(head)


LABELS = {"bash": "Bash", "read_file": "Read", "search": "Search", "replace": "Replace", "write_file": "Write", "delegate": "Delegate"}


def _summary(name: str, result: str) -> str:
    """One readable line for a tool result."""
    lines = result.splitlines()
    first = lines[0] if lines else ""
    if first.startswith(("error:", "denied", "blocked:", "timeout")):
        return first[:300]
    if name == "bash":
        return f"{first} · {len(lines) - 1} lines"
    if name == "read_file":
        return f"{len(lines)} lines"
    if name == "delegate":
        return "done"
    return first[:300]


_DSML_OPEN = r"<[|｜]DSML[|｜]\s*tool_calls\s*>"
_DSML_TAIL = r"<[|｜]DSML[|｜]\s*invoke\b.*?(?:</[|｜]DSML[|｜]\s*invoke\s*>|$)"
_DSML_INVOKE = r"<[|｜]DSML[|｜]\s*invoke\s+name=\"([^\"]+)\"[^>]*>(.*?)</[|｜]DSML[|｜]\s*invoke\s*>"
_DSML_PARAM = r"<[|｜]DSML[|｜]\s*parameter\s+name=\"([^\"]+)\">(.*?)</[|｜]DSML[|｜]\s*parameter\s*>"


def _dsml(text: str) -> tuple[str, list[dict]]:
    """Split a DeepSeek tool call written as DSML text into prose and OpenAI-style calls."""
    calls = [
        {
            "id": f"dsml-{i}",
            "type": "function",
            "function": {
                "name": m.group(1),
                "arguments": json.dumps(
                    {p.group(1): p.group(2).strip() for p in re.finditer(_DSML_PARAM, m.group(2), re.S)},
                    ensure_ascii=False,
                ),
            },
        }
        for i, m in enumerate(re.finditer(_DSML_INVOKE, text, re.S))
    ]
    clean = re.sub(_DSML_OPEN + r".*?(?:</[|｜]DSML[|｜]\s*tool_calls\s*>|$)", "", text, flags=re.S)
    clean = re.sub(_DSML_TAIL, "", clean, flags=re.S)
    return clean.strip(), calls


_QUIET = False  # a confirmation owns the terminal: other tasks keep their output buffered


def _status(text: str) -> None:
    """A parent-level progress line; dropped while a confirmation prompt is open."""
    if not _QUIET:
        print(text)


def _tok(n) -> str:
    """Compact token count: 999, 1.2k, 43.2k, 327k, 1.0M, 42.99M."""
    n = max(0, int(n or 0))
    if n < 1000:
        return str(n)
    if n < 1_000_000:
        return f"{n / 1000:.1f}k".replace(".0k", "k")
    v = f"{n / 1_000_000:.2f}".rstrip("0").rstrip(".")
    return (v if "." in v else v + ".0") + "M"


def _bar(pct: float, cells: int = 10) -> str:
    """A filled/empty context bar; one cell is lit as soon as anything is used."""
    filled = 0 if pct <= 0 else min(cells, max(1, round(pct * cells / 100)))
    return "▓" * filled + "░" * (cells - filled)


def _pct(used: int, lim: int) -> str:
    if not lim:
        return "—"
    p = used * 100 / lim
    return "<1" if 0 < p < 1 else f"{p:.0f}"


def _add_usage(stats: dict, usage: dict | None) -> None:
    """Add one model call to the session totals; every call counts, even a usage-less one."""
    u = usage or {}
    o = u.get("opencode") or {}
    inp = int(u.get("prompt_tokens") or 0)
    out = int(u.get("completion_tokens") or 0)
    cached = int((u.get("prompt_tokens_details") or {}).get("cached_tokens") or 0)
    think = int((u.get("completion_tokens_details") or {}).get("reasoning_tokens") or 0)
    stats["in"] = stats.get("in", 0) + inp
    stats["out"] = stats.get("out", 0) + out
    stats["cached"] = stats.get("cached", 0) + cached
    stats["think"] = stats.get("think", 0) + think
    stats["list"] = stats.get("list", 0.0) + float(o.get("list_cost") or 0)
    stats["cost"] = stats.get("cost", 0.0) + float(o.get("allowance") or 0)
    stats["rounds"] = stats.get("rounds", 0) + 1
    stats["last"] = inp or stats.get("last", 0)
    stats["bill"] = o.get("billing_source") or stats.get("bill", "")


def _merge_usage(stats: dict, sub: dict) -> None:
    """Fold a sub-agent's totals into the session totals."""
    for k in ("in", "out", "cached", "think", "list", "rounds"):
        stats[k] = stats.get(k, 0) + sub.get(k, 0)
    stats["cost"] = stats.get("cost", 0.0) + sub.get("cost", 0.0)
    stats["bill"] = stats.get("bill") or sub.get("bill", "")


def _reset_usage(stats: dict) -> None:
    stats.update(
        {"cost": 0.0, "list": 0.0, "in": 0, "out": 0, "cached": 0, "think": 0,
         "rounds": 0, "last": 0, "bill": ""}
    )


def _toolbar_text(stats: dict) -> str:
    """The always-visible line under the prompt: context fill, cache hit, session tokens, cost."""
    used, lim = int(stats.get("last") or 0), int(stats.get("ctx") or 0)
    pct = used * 100 / lim if lim else 0
    ctx = (
        f"ctx {_pct(used, lim)}% {_bar(pct)} {_tok(used)}/{_tok(lim)}"
        if lim else f"ctx {_tok(used)}"
    )
    inp, cached = int(stats.get("in") or 0), int(stats.get("cached") or 0)
    cache = f"cache {min(100, round(cached * 100 / inp))}%" if inp else "cache —"
    total = _tok(inp + int(stats.get("out") or 0))
    return f" {ctx} · {cache} · {total} tok · ${float(stats.get('cost') or 0):.4f} "


def _usage_panel(stats: dict, model: str, sid: str, effort: str = "") -> str:
    """The /usage block: the same picture as the web token panel, for one session."""
    inp = int(stats.get("in") or 0)
    out = int(stats.get("out") or 0)
    cached = int(stats.get("cached") or 0)
    think = int(stats.get("think") or 0)
    used, lim = int(stats.get("last") or 0), int(stats.get("ctx") or 0)
    pct = used * 100 / lim if lim else 0
    tag = f"{model} ({effort})" if effort else model
    lines = [f"usage · session {sid[:6]} · {int(stats.get('rounds') or 0)} rounds"]
    if lim:
        lines.append(f"  context   {used:,} / {lim:,}   {pct:.0f}%   {_bar(pct, 20)}")
    else:
        lines.append(f"  context   {used:,} (model limit unknown; /model loads it)")
    lines.append(f"  tokens    {inp + out:,} total · {inp:,} in · {out:,} out ({think:,} reasoning)")
    if inp:
        uncached = max(0, inp - cached)
        hit = min(100, round(cached * 100 / inp))
        lines.append(f"  cache     {hit}% hit · {cached:,} cached · {uncached:,} uncached")
    else:
        lines.append("  cache     —")
    lines.append(
        f"  cost      ${float(stats.get('cost') or 0):.4f} allowance · "
        f"${float(stats.get('list') or 0):.4f} list · {stats.get('bill') or '—'}"
    )
    lines.append(f"  model     {tag}" + (f" · orchestrator → {stats['sub']}" if stats.get("sub") else ""))
    return "\n".join(lines)


def _ctx_env() -> int:
    try:
        return int(os.getenv("QWM_CONTEXT_LIMIT", "0") or 0)
    except ValueError:
        return 0


def _ctx_from_md(md: dict, mid: str) -> int:
    """models.dev context limit for a model id; 0 when unknown."""
    if not isinstance(md, dict):
        return 0
    for prov in ("opencode-go", "opencode"):
        models = (md.get(prov) or {}).get("models") or {}
        lim = ((models.get(mid) or {}).get("limit") or {}).get("context") or 0
        if lim:
            return int(lim)
    return 0


def _cached_ctx(mid: str) -> int:
    """Context limit from the local models.dev cache, so the first turn knows the window."""
    try:
        md = json.loads((_chat._cache_dir() / "cache_models.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    return _ctx_from_md(md, mid)


async def _warm_ctx(session, current, stats: dict, prompt=None) -> None:
    """Best effort: fetch models.dev in the background so the toolbar gets the limit."""
    try:
        md = await _chat._cached_json(session, "https://models.dev/api.json", "cache_models.json")
        lim = _ctx_from_md(md, current()) if isinstance(md, dict) else 0
    except Exception:
        return
    if lim and not stats.get("ctx"):
        stats["ctx"] = lim
        if prompt is not None:
            with contextlib.suppress(Exception):
                prompt.app.invalidate()  # the bar is already on screen: redraw it with the limit


class _Prefixed:
    """Line output for one parallel task: every complete line carries a tag and is written at once.

    Partial writes (streamed bash output) wait in a buffer until the newline, so two tasks can
    never interleave inside one line. While a confirmation prompt is open all tasks stay buffered.
    """

    def __init__(self, tag: str):
        self.tag, self.buf = tag, ""

    def __call__(self, text, dim: bool = False, end: str = "\n", **_) -> None:
        self.write(("\033[2m" + text + "\033[0m" if dim else text) + end)

    def write(self, text: str) -> None:
        self.buf += text
        if not _QUIET:
            self._lines()

    def _lines(self) -> None:
        while "\n" in self.buf:
            line, self.buf = self.buf.split("\n", 1)
            sys.stdout.write(f"\033[2m{self.tag}\033[0m{line}\n")
        sys.stdout.flush()

    def release(self) -> None:
        self._lines()

    def flush(self) -> None:
        if _QUIET:  # end the line in the buffer now, so it does not merge with the next one
            if self.buf and not self.buf.endswith("\n"):
                self.buf += "\n"
            return
        self._lines()
        if self.buf:  # a task ends mid-line: give the remainder its own tagged line
            sys.stdout.write(f"\033[2m{self.tag}\033[0m{self.buf}\n")
            self.buf = ""
            sys.stdout.flush()


async def _delegate(session, task, sid, model, stats, confirm_fn, messages, out=None) -> str:
    """Run the task on the sub-agent model in its own context; return its final answer."""
    system = messages[0]["content"] if messages and messages[0].get("role") == "system" else SYSTEM
    msgs = [
        {
            "role": "system",
            "content": system + "\nYou are a sub-agent: do the task with the tools, then reply with the result only.",
        },
        {"role": "user", "content": task},
    ]
    sub = {"cost": 0.0, "ctx": 0, "effort": stats.get("effort")}
    say = out or _Prefixed("  │ ")
    await turn(session, msgs, sid, model, sub, confirm_fn, say)
    say.flush()
    _merge_usage(stats, sub)
    return next(
        (m["content"] for m in reversed(msgs) if m["role"] == "assistant" and m.get("content")),
        "sub-agent returned no answer",
    )


async def _delegate_many(session, tasks, sid, model, stats, confirm_fn, messages) -> str:
    """Run independent tasks on sub-agents at once; each task's output is tagged and line-atomic."""
    if len(tasks) == 1:
        return await _delegate(session, tasks[0], sid, model, stats, confirm_fn, messages)
    total, limit = len(tasks), min(_conc(), len(tasks))
    running = 0
    answers: list[str] = [""] * total
    writers: list[_Prefixed] = []
    sem = asyncio.Semaphore(limit)
    lock = asyncio.Lock()
    _status(f"\n\033[2m● Delegate  {total} tasks · parallel {limit}\033[0m")

    async def one(i: int, task: str) -> None:
        nonlocal running
        async with sem:
            running += 1
            out = _Prefixed(f"  │{i} ")
            writers.append(out)
            out(f"\033[2mstart · {running} running\033[0m")

            async def confirm_one(question: str) -> bool:  # one question at a time, under its own tag
                global _QUIET
                async with lock:
                    out.flush()
                    _QUIET = True
                    try:
                        return await confirm_fn(f"│{i} {question}")
                    finally:
                        _QUIET = False
                        for writer in writers:
                            writer.release()

            try:
                answers[i - 1] = await _delegate(session, task, sid, model, stats, confirm_one, messages, out)
            except Exception as e:  # one failed sub-agent must not cancel the others
                answers[i - 1] = f"error: {e}"
                out(f"error: {e}")
            finally:
                out.flush()
                running -= 1
                out(f"\033[2mdone · {running} running\033[0m")

    async with asyncio.TaskGroup() as tg:
        for i, task in enumerate(tasks, 1):
            tg.create_task(one(i, task))
    return "\n\n".join(f"[{i}] {answer}" for i, answer in enumerate(answers, 1))


async def turn(
    session,
    messages,
    sid,
    model,
    stats: dict,
    confirm_fn=confirm,
    out=None,
) -> None:
    # a sub-agent writes through out (tagged, line-atomic); the main turn writes to the terminal
    say = print if out is None else out

    if out is None:
        emit = _print  # stream() draws its spinner only for this exact callable
    else:
        def emit(text: str, dim: bool = False) -> None:
            out.write(f"\033[2m{text}\033[0m" if dim else text)

    def fresh() -> None:
        """A streamed chunk can leave a partial line; the next line must not continue it."""
        if out is not None:
            out.flush()

    # one extra tools-free round so the cap still ends with an answer, not a dangling tool result;
    # QWM_MAX_ROUNDS=0 turns the cap off
    rnd = 0
    while True:
        final = MAX_ROUNDS > 0 and rnd == MAX_ROUNDS
        rnd += 1
        gap = "" if out is not None else "\n"
        if final:
            fresh()
            say(f"{gap}[stop: {MAX_ROUNDS} tool rounds, asking for summary]")
        # in orchestrator mode the main model may read; every command and write goes through the sub-agent
        tools = None if final else (
            [*[t for t in SCHEMAS if t["function"]["name"] == "read_file"], DELEGATE] if stats.get("sub") else SCHEMAS
        )
        # on the summary round the model sometimes replies with a DSML tool call instead of prose:
        # do not stream it (the markup must not reach the screen) and drop it after the parse
        reply = await stream(
            session, messages, tools=tools, sid=sid, model=model, effort=stats.get("effort"),
            emit=(lambda *_, **__: None) if final else emit,
        )
        _add_usage(stats, reply.usage)
        clean, leaked = _dsml(reply.text)
        if final and clean:
            fresh()
            say(clean)
        fresh()
        say(f"{gap}\033[2m{reply.line(stats['cost'], stats.get('ctx', 0))}\033[0m")
        if final:
            # no tools were offered on this round, so a call written anyway is not run
            if leaked:
                say("\033[2m[tool call not run: round limit reached; set QWM_MAX_ROUNDS=0 to disable it, or continue]\033[0m")
            messages.append({"role": "assistant", "content": clean})
            return
        calls = reply.calls or leaked
        if not calls:
            messages.append({"role": "assistant", "content": clean})
            return


        messages.append(
            {"role": "assistant", "content": clean or None, "tool_calls": calls}
        )


        for call in calls:
            name = call["function"]["name"]
            try:
                args = json.loads(call["function"]["arguments"] or "{}")
            except json.JSONDecodeError:
                result = "error: invalid JSON arguments"
            else:
                if not isinstance(args, dict):
                    result = "error: tool arguments must be a JSON object"
                else:
                    first_task = args["tasks"][0] if isinstance(args.get("tasks"), list) and args["tasks"] else ""
                    raw = str(
                        args.get("cmd") or args.get("command") or args.get("pattern")
                        or args.get("path") or args.get("task") or first_task or ""
                    ).strip()
                    target = raw.splitlines()[0] if raw else ""
                    multi = name == "delegate" and isinstance(args.get("tasks"), list) and len(args["tasks"]) > 1
                    if not multi:  # the parallel delegate prints its own header with the task count
                        fresh()
                        say(f"\033[2m● {LABELS.get(name, name)}  {target}\033[0m", flush=True)
                    if name == "delegate" and stats.get("sub"):
                        raw_tasks = args.get("tasks")
                        tasks = (
                            [str(t).strip() for t in raw_tasks if str(t).strip()]
                            if isinstance(raw_tasks, list) else []
                        )
                        if not tasks:
                            task = str(args.get("task") or "").strip()
                            tasks = [task] if task else []
                        if not tasks:
                            result = "error: missing 'task' or 'tasks'"
                        elif len(tasks) > 5:
                            result = "error: at most 5 tasks in one delegate call"
                        else:
                            result = await _delegate_many(session, tasks, sid, stats["sub"], stats, confirm_fn, messages)
                    else:
                        result = await run(name, args, confirm_fn, say)
            fresh()
            say(f"\033[2m  └ {_summary(name, result)}\033[0m")
            messages.append(
                {"role": "tool", "tool_call_id": call["id"], "content": result}
            )


SESSIONS_DIR = Path.cwd() / ".qwm" / "sessions"
COMMANDS = {
    "/model": "pick a model or switch to <n|name>",
    "/provider": "set a custom base URL and API key",
    "/effort": "pick or set reasoning effort",
    "/scope": "show or set authorized scope (<text>)",
    "/orch": "pick the orchestrator and sub-agent models",
    "/session": "pick or load a saved session",
    "/auto": "toggle auto-approve for tools",
    "/usage": "context window fill, session tokens, cache hit, cost",
    "/update": "upgrade qwm to latest version",
    "/new": "start a new chat",
    "/clear": "start fresh session",
    "/help": "show this list",
    "/exit": "quit",
    "/q": "quit",
}

USAGE = {
    "/model": "/model [n|name]      switch model; bare /model opens the picker",
    "/provider": "/provider [url] [key]  set a custom provider; bare /provider asks for url and key",
    "/effort": "/effort [level]     pick or set low | medium | high | xhigh | max | off",
    "/scope": "/scope <text>        set authorized scope; /scope - clears it",
    "/orch": "/orch                pick the main model, then the sub-agent; /orch off disables",
    "/session": "/session [n|id]    load a saved session; bare /session opens the picker",
    "/auto": "/auto                 toggle tool auto-approve",
    "/usage": "/usage                context window fill, session tokens, cache hit, cost",
    "/update": "/update             upgrade qwm to the latest version",
    "/new": "/new                   start a new chat; same as /clear",
    "/clear": "/clear               start a fresh session",
    "/help": "/help [command]       show all commands or one command's usage",
    "/exit": "/exit                 quit",
    "/q": "/q                       quit",
}


def _repo_slug() -> str:
    if env := os.getenv("QWM_REPO", "").strip():
        return env.removeprefix("https://github.com/").strip("/")
    try:
        urls = metadata("qwm").get_all("Project-URL") or []
    except PackageNotFoundError:  # /update replaces the tool env under a running process
        return ""
    for u in urls:
        if "github.com/" in u:
            return u.split("github.com/", 1)[1].strip("/ ")
    return ""


# version compare for the update check: numeric parts before a prerelease suffix (1.0.0-rc1 -> 1.0.0)
def _ver(s: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", s.split("-")[0]))


async def _latest_tag(session) -> str:
    if os.getenv("QWM_UPDATE_CHECK", "1").strip().lower() in ("0", "off", "no", "false"):
        return ""
    slug = _repo_slug()
    if not slug or slug.startswith("OWNER/"):
        return ""
    cp = _chat._cache_dir() / "cache_update.json"
    try:
        if cp.is_file() and time.time() - cp.stat().st_mtime < 3600:
            cached = json.loads(cp.read_text(encoding="utf-8"))
            if isinstance(cached, dict):
                return cached.get("latest", "")
    except (OSError, ValueError):
        pass
    try:
        async with session.get(
            f"https://api.github.com/repos/{slug}/tags?per_page=10",
            headers={"User-Agent": "qwm"},
            timeout=aiohttp.ClientTimeout(total=1.5),
        ) as r:
            if r.status >= 400:
                return ""
            tags = [t.get("name", "") for t in (await r.json(content_type=None) or [])]
    except (aiohttp.ClientError, TimeoutError, ValueError, TypeError):
        return ""
    best = max((t for t in tags if _ver(t)), key=_ver, default="")
    best = best if _ver(best) > _ver(VER) else ""
    try:
        cp.parent.mkdir(parents=True, exist_ok=True)
        cp.write_text(json.dumps({"ts": int(time.time()), "latest": best}), encoding="utf-8")
    except OSError:
        pass
    return best


def _diff_text(data: dict, new: str) -> str:
    """git-pull style summary of a GitHub compare payload; "" when it has no files."""
    if not isinstance(data, dict):
        return ""
    files = [f for f in (data.get("files") or []) if isinstance(f, dict)]
    if not files:
        return ""
    add = sum(int(f.get("additions") or 0) for f in files)
    rem = sum(int(f.get("deletions") or 0) for f in files)
    commits = data.get("total_commits") or len(data.get("commits") or [])
    color = sys.stdout.isatty()

    def paint(text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if color else text

    out = [
        f"updated -> {new} · {commits} commits · {len(files)} files · "
        f"{paint('+' + str(add), '32')} {paint('-' + str(rem), '31')}"
    ]
    for f in files[:30]:
        mark = {"added": "+", "removed": "-"}.get(f.get("status"), "~")
        line = f" {mark} {f.get('filename', '?')} (+{int(f.get('additions') or 0)} -{int(f.get('deletions') or 0)})"
        out.append(paint(line, "32") if mark == "+" else paint(line, "31") if mark == "-" else line)
    if len(files) > 30:
        out.append(f" ... {len(files) - 30} more files")
    return "\n".join(out)


async def _update_diff(session, slug: str, old: str, new: str) -> str:
    """What the update changes, from the GitHub compare API; "" when it is not available."""
    if not (slug and old and new and _ver(new) > _ver(old)):
        return ""
    for ref in (f"v{old}", old):
        try:
            async with session.get(
                f"https://api.github.com/repos/{slug}/compare/{ref}...{new}",
                headers={"User-Agent": "qwm", "Accept": "application/vnd.github+json"},
                timeout=aiohttp.ClientTimeout(total=8),
            ) as r:
                if r.status >= 400:
                    continue
                return _diff_text(await r.json(content_type=None) or {}, new)
        except (aiohttp.ClientError, TimeoutError, ValueError, TypeError):
            continue
    return ""


def _complete_matches(text: str, models: list[dict], sessions: list[dict]) -> list[str]:
    if not text.startswith("/"):
        return []
    parts = text.split(" ")
    if len(parts) == 1:
        return [c for c in COMMANDS if c.startswith(text)]
    if len(parts) > 2:
        return []
    head, arg = parts
    if head == "/effort":
        opts = [*EFFORTS, "off", "default"]
    elif head == "/model":
        opts = [m.get("id", "") for m in models] + [str(i) for i in range(1, len(models) + 1)]
    elif head == "/session":
        opts = [str(i) for i in range(1, len(sessions) + 1)]
        opts += [str(s.get("sid", ""))[:8] for s in sessions if s.get("sid")]
    elif head == "/help":
        opts = list(COMMANDS) + [c[1:] for c in COMMANDS]
    elif head == "/orch":
        opts = ["off"]
    else:
        return []
    return list(dict.fromkeys(o for o in opts if o and o.startswith(arg)))


def _session_label(s: dict) -> str:
    ts = time.strftime("%m-%d %H:%M", time.localtime(s.get("ts", 0)))
    msgs = s.get("messages", [])
    first = next((str(m.get("content") or "") for m in msgs if m.get("role") == "user"), "")
    return f"{ts} · {s.get('model', '?')} · {len(msgs)} msgs · {first[:40]!r}"


def _print_history(messages: list[dict], cap: int = 4000) -> None:
    rows = [
        m for m in messages
        if m.get("role") in ("user", "assistant")
        and isinstance(m.get("content"), str)
        and m["content"].strip()
    ]
    if not rows:
        return
    print(f"\033[2m--- history: {len(rows)} messages ---\033[0m")
    for i, m in enumerate(rows):
        if i:
            print()
        text = m["content"].strip()
        if len(text) > cap:
            text = text[:cap] + f"\n\033[2m[... {len(text) - cap} chars omitted]\033[0m"
        print(f"\033[2m{'you' if m['role'] == 'user' else 'assistant'}:\033[0m {text}")
    print("\033[2m--- end history ---\033[0m")


def _model_label(m: dict) -> str:
    aa = f"AA {m['aa']:>4.1f}" if m["aa"] is not None else "AA   - "
    pin = f"${m['in']:.2f}" if m["in"] is not None else "  -  "
    pout = f"${m['out']:.2f}" if m["out"] is not None else "  -  "
    ctx = f"{m['ctx'] // 1000}k" if m["ctx"] else "-"
    return f"{m['id']:<30} {aa}  {pin}/{pout}  ctx {ctx}"


def _read_key(fd: int) -> bytes:
    b = os.read(fd, 1)
    if b != b"\x1b":
        return b

    def more() -> bytes:
        r, _, _ = select.select([fd], [], [], 0.03)
        return os.read(fd, 1) if r else b""

    c = more()
    if not c:
        return b"\x1b"
    seq = b"\x1b" + c
    if c not in (b"[", b"O"):
        return seq
    d = more()
    if not d:
        return seq
    seq += d
    if d in b"123456":
        seq += more()
    return seq


def _pick_move(key: bytes, sel: int, count: int, page: int) -> int | None:
    if key in (b"\x1b[A", b"k"):
        return max(0, sel - 1)
    if key in (b"\x1b[B", b"j"):
        return min(count - 1, sel + 1)
    if key == b"\x1b[5~":
        return max(0, sel - page)
    if key == b"\x1b[6~":
        return min(count - 1, sel + page)
    if key in (b"\x1b[H", b"\x1b[1~"):
        return 0
    if key in (b"\x1b[F", b"\x1b[4~"):
        return count - 1
    return None


def _pick(items: list[str], title: str = "select", start: int = 0) -> int | None:
    if not items or not sys.stdin.isatty():
        return None
    fd = sys.stdin.fileno()
    size = shutil.get_terminal_size()
    width = max(20, size.columns - 4)
    rows = max(1, min(len(items), size.lines - 4))
    labels = [s[:width] for s in items]
    sel = max(0, min(start, len(items) - 1))
    offset = max(0, min(sel, len(items) - rows))
    drawn = 0

    def draw() -> None:
        nonlocal drawn
        lines = []
        for i in range(offset, min(offset + rows, len(labels))):
            if i == sel:
                lines.append(f"\x1b[7m> {labels[i]}\x1b[0m\x1b[K")
            else:
                lines.append(f"  {labels[i]}\x1b[K")
        if drawn:
            print(f"\x1b[{drawn - 1}A\r", end="", flush=True)
        print("\n".join(lines), end="", flush=True)
        drawn = len(lines)

    old = termios.tcgetattr(fd)
    print(f"\x1b[2m  {title}: ↑/↓ move · PgUp/PgDn · Enter select · Esc cancel\x1b[0m")
    try:
        tty.setcbreak(fd)
        print("\x1b[?25l", end="", flush=True)
        draw()
        while True:
            key = _read_key(fd)
            if key in (b"\r", b"\n"):
                return sel
            if key in (b"\x1b", b"q", b"Q"):
                return None
            nxt = _pick_move(key, sel, len(items), rows)
            if nxt is None:
                continue
            sel = nxt
            if sel < offset:
                offset = sel
            elif sel >= offset + rows:
                offset = sel - rows + 1
            draw()
    except KeyboardInterrupt:
        return None
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        print("\x1b[?25h", end="", flush=True)
        if drawn:
            print(f"\x1b[{drawn - 1}A\r", end="", flush=True)
            for i in range(drawn):
                print("\x1b[2K", end="")
                if i < drawn - 1:
                    print("\n", end="")
            print(f"\x1b[{drawn - 1}A\r", end="", flush=True)


def _prompt_session(models=lambda: [], sessions=lambda: [], bar=None):
    """Session whose menu lists commands with descriptions as soon as / is typed."""
    from prompt_toolkit import PromptSession
    from prompt_toolkit.completion import Completer, Completion
    from prompt_toolkit.key_binding import KeyBindings
    from prompt_toolkit.styles import Style, merge_styles
    from prompt_toolkit.styles.defaults import default_ui_style

    class _C(Completer):
        def get_completions(self, document, complete_event):
            line = document.text_before_cursor
            word = line.rsplit(" ", 1)[-1]
            for m in _complete_matches(line, models(), sessions()):
                yield Completion(m, start_position=-len(word), display_meta=COMMANDS.get(m, ""))

    kb = KeyBindings()

    @kb.add("s-tab")
    def _(event):
        # None marks Shift+Tab for the caller; what was typed stays in the session buffer
        event.app.exit(result=None)

    toolbar = None
    if bar is not None:
        def toolbar() -> str:
            # the bar is one line: cut it to the terminal width instead of wrapping the prompt
            return bar()[: max(1, shutil.get_terminal_size().columns - 1)]

    # the menu is clipped to the reserved rows minus one, so all commands need room
    return PromptSession(
        completer=_C(),
        complete_while_typing=True,
        reserve_space_for_menu=len(COMMANDS) + 1,
        key_bindings=kb,
        bottom_toolbar=toolbar,
        # a dim status line, not the default reverse-video bar
        style=merge_styles([
            default_ui_style(),
            Style.from_dict({
                "bottom-toolbar": "fg:#808080 noreverse",
                "bottom-toolbar.text": "fg:#808080",
            }),
        ]),
    )


def _prefs_path() -> Path:
    return _home_config().parent / "prefs.json"


def _load_prefs(path: Path | None = None) -> dict:
    p = path or _prefs_path()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_prefs(data: dict, path: Path | None = None) -> None:
    p = path or _prefs_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data), encoding="utf-8")
    except OSError:
        pass


def _qwm_ignored() -> bool:
    """False only in a git work tree that does not ignore .qwm/ (sessions and the audit log)."""
    try:
        # 0 ignored, 1 not, 128 no repo; git prints "fatal: not a git repository" to stderr outside a work tree
        rc = subprocess.run(["git", "check-ignore", "-q", ".qwm/"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
        return rc != 1
    except OSError:  # git not installed
        return True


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
            rec = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(rec, dict) and isinstance(rec.get("sid"), str):
            msgs = rec.get("messages")
            rec["messages"] = [m for m in msgs if isinstance(m, dict)] if isinstance(msgs, list) else []
            ts = rec.get("ts", 0)
            rec["ts"] = ts if isinstance(ts, (int, float)) else 0
            items.append(rec)

    def _ts(s: dict):
        t = s.get("ts", 0)
        return t if isinstance(t, (int, float)) else 0

    items.sort(key=_ts, reverse=True)
    return items


async def loop(model: str, auto: bool = False, effort: str = EFFORT, scope: str = "") -> None:
    scope = (scope or os.getenv("QWM_SCOPE", "")).strip()
    os.environ["QWM_SCOPE"] = scope
    models_cache: list[dict] = []
    sessions_cache: list[dict] = []
    stats = {
        "cost": 0.0,
        "ctx": _cached_ctx(model) or _ctx_env(),
        "auto": auto,
        "effort": effort,
        "sub": "",
        "in": 0, "out": 0, "cached": 0, "think": 0,
        "list": 0.0, "rounds": 0, "last": 0, "bill": "",
    }
    ps = _prompt_session(
        lambda: models_cache,
        lambda: sessions_cache or _list_sessions(),
        lambda: _toolbar_text(stats),
    ) if sys.stdin.isatty() else None
    prefill = ""
    base =[{"role": "system", "content": _system(scope)}] if SYSTEM else []
    messages = list(base)
    sid = uuid.uuid4().hex
    eff_tag = f" · effort {effort or 'default'}"
    plain = model  # the normal-mode model; orchestrator mode has its own main model

    def ctx_of(mid: str) -> int:
        return next((m.get("ctx", 0) for m in models_cache if m["id"] == mid), 0) or _cached_ctx(mid)

    def orch_off() -> None:
        nonlocal model
        if stats["sub"]:
            model, stats["sub"] = plain, ""
            stats["ctx"] = ctx_of(model)
        print(f"orchestrator: off · model {model}")

    def orch_on() -> bool:
        nonlocal model, plain
        p = _load_prefs()
        main, sub = p.get("orch_main"), p.get("orch_sub")
        if not (isinstance(main, str) and isinstance(sub, str) and main and sub):
            return False
        if not stats["sub"]:
            plain = model
        model, stats["sub"] = main, sub
        stats["ctx"] = ctx_of(model)
        print(f"orchestrator: on · main {model} · sub-agent {sub}")
        return True

    async def pick_orch() -> None:
        nonlocal model, plain, models_cache
        if not models_cache:
            models_cache = await list_models(session)
        if not models_cache:
            print("orchestrator: no models available; check QWM_BASE_URL or network")
            return
        if not sys.stdin.isatty():
            for i, m in enumerate(models_cache, 1):
                print(f"[{i:>3}] {m['id']}")
            print("orchestrator: run /orch in a terminal to pick the main and the sub-agent model")
            return
        ids = [m["id"] for m in models_cache]
        labels = [_model_label(m) for m in models_cache]
        main = _pick(labels, "orchestrator: main model", ids.index(model) if model in ids else 0)
        if main is None:
            print("orchestrator: unchanged")
            return
        sub = _pick(labels, "orchestrator: sub-agent model", ids.index(stats["sub"]) if stats["sub"] in ids else 0)
        if sub is None:
            print("orchestrator: unchanged")
            return
        if not stats["sub"]:
            plain = model
        model, stats["sub"] = ids[main], ids[sub]
        stats["ctx"] = models_cache[main].get("ctx", 0)
        _save_prefs({**_load_prefs(), "orch_main": model, "orch_sub": stats["sub"]})
        print(f"orchestrator: on · main {model} · sub-agent {stats['sub']} · saved")

    def load_session(s: dict) -> None:
        nonlocal sid, model, messages
        sid = s["sid"]
        model = s.get("model", model) if isinstance(s.get("model"), str) else model
        saved = [m for m in s.get("messages", []) if isinstance(m, dict)]
        messages = list(base) + saved
        _reset_usage(stats)
        stats["ctx"] = _cached_ctx(model) or _ctx_env()
        print(f"loaded {sid[:8]} · {model} · {len(saved)} msgs")
        _print_history(saved)

    evloop = asyncio.get_running_loop()
    watch = {"fd": None, "on": False, "saved": None, "last": 0.0, "task": None, "stopped": False, "typed": ""}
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
        else:
            watch["typed"] += _typed(data)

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
        print(f"{question} [y/N/a] ", end="", flush=True)
        try:
            if watch["fd"] is None:
                ans = input().strip().lower()
            else:
                # read through the loop, not input() in a thread: Ctrl-C can then cancel the wait at once,
                # and no thread is left holding stdin
                line = evloop.create_future()

                def _answer() -> None:
                    try:
                        data = os.read(watch["fd"], 1024)  # canonical mode hands over one line per read
                    except OSError:
                        data = b""
                    if not line.done():
                        line.set_result(data.decode(errors="replace"))

                evloop.add_reader(watch["fd"], _answer)
                try:
                    ans = (await line).strip().lower()
                finally:
                    evloop.remove_reader(watch["fd"])
        finally:
            _arm()
        if ans == "a":
            stats["auto"] = True
            return True
        return ans == "y"

    async def command(text: str) -> str | None:
        """Run a slash command: "" when it was handled, "exit" to quit, None when the text is a message."""
        nonlocal model, messages, sid, scope, sessions_cache, models_cache
        if text in ("/", "/help"):
            for cmd, desc in COMMANDS.items():
                print(f"  {cmd:<10} {desc}")
            return ""
        if text.startswith("/help "):
            cmd = text[6:].strip()
            cmd = cmd if cmd.startswith("/") else "/" + cmd
            print(f"  {USAGE.get(cmd, f'unknown command: {cmd}')}")
            return ""
        if text in ("/exit", "/q"):
            return "exit"
        if text == "/auto":
            stats["auto"] = not stats["auto"]
            print(f"auto: {'on' if stats['auto'] else 'off'}")
            return ""
        if text == "/usage":
            print(f"\033[2m{_usage_panel(stats, model, sid, stats['effort'])}\033[0m")
            return ""
        if text in ("/clear", "/new"):
            messages = list(base)
            sid = uuid.uuid4().hex
            _reset_usage(stats)
            print("new chat" if text == "/new" else "cleared")
            return ""
        if text == "/update":
            if stats.get("updated"):  # the tool env now holds other code; the running process is stale
                print("already updated, restart qwm")
                return ""
            slug = _repo_slug()
            cmd = (
                ["uv", "tool", "install", "--force", f"git+https://github.com/{slug}"]
                if slug and not slug.startswith("OWNER/")
                else ["uv", "tool", "upgrade", "qwm"]
            )
            rc = await asyncio.to_thread(subprocess.call, cmd)
            if rc == 0:
                stats["updated"] = True
                diff = await _update_diff(session, slug, VER, latest) if latest else ""
                print(diff or "updated, restart qwm")
            else:
                print(f"update failed (exit {rc})")
            return ""
        if text == "/session":
            sessions_cache = _list_sessions()
            if not sessions_cache:
                print("no saved sessions")
                return ""
            if not sys.stdin.isatty():
                for i, s in enumerate(sessions_cache, 1):
                    print(f"[{i:>2}] {_session_label(s)}")
                return ""
            start = next((i for i, s in enumerate(sessions_cache) if s.get("sid") == sid), 0)
            labels = [f"{i:>2} {_session_label(s)}" for i, s in enumerate(sessions_cache, 1)]
            picked = _pick(labels, "session", start)
            if picked is not None:
                load_session(sessions_cache[picked])
            return ""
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
                return ""
            load_session(picked)
            return ""
        if text == "/effort":
            opts = [*EFFORTS, "off"]
            cur = stats["effort"] or "off"
            if not sys.stdin.isatty():
                print(f"effort: {stats['effort'] or 'default'} · options: {', '.join(opts)}")
                return ""
            labels = [f"{'*' if o == cur else ' '} {o}" for o in opts]
            picked = _pick(labels, "effort", opts.index(cur) if cur in opts else 0)
            if picked is None:
                print(f"effort: {stats['effort'] or 'default'}")
                return ""
            val = "" if opts[picked] == "off" else opts[picked]
            stats["effort"] = val
            _save_prefs({**_load_prefs(), "effort": val})
            print(f"effort: {val or 'default'} · saved")
            return ""
        if text.startswith("/effort "):
            val = _effort(text[8:])
            if val and val not in EFFORTS:
                print(f"effort: invalid {text[8:].strip()!r}; use {', '.join(EFFORTS)} or off")
                return ""
            stats["effort"] = val
            _save_prefs({**_load_prefs(), "effort": val})
            print(f"effort: {stats['effort'] or 'default'} · saved")
            return ""
        if text == "/scope":
            print(f"scope: {scope or 'not set'} · set with /scope <text>, clear with /scope -")
            return ""
        if text.startswith("/scope "):
            scope = text[7:].strip()
            if scope.lower() in ("-", "clear", "off", "none"):
                scope = ""
            os.environ["QWM_SCOPE"] = scope
            base[:] = [{"role": "system", "content": _system(scope)}] if SYSTEM else []
            messages = list(base) + [m for m in messages if m.get("role") != "system"]
            print(f"scope: {scope or 'cleared'}")
            return ""
        if text == "/provider" or text.startswith("/provider "):
            args = text.split()[1:]
            if not args and not sys.stdin.isatty():
                key_set = "set" if os.getenv("QWM_API_KEY", "").strip() else "missing"
                print(f"provider: {_chat.BASE} · key {key_set} · set with /provider <url> <key>")
                return ""
            url = args[0] if args else ""
            key = args[1] if len(args) > 1 else ""
            if ps is not None:
                if not url:
                    url = (await ps.prompt_async(f"base URL [{_chat.BASE}]: ")).strip()
                if not key:
                    key = (await ps.prompt_async("API key [keep]: ", is_password=True)).strip()
            url = url or _chat.BASE
            key = key or os.getenv("QWM_API_KEY", "").strip()
            if not url.startswith(("http://", "https://")):
                print(f"provider: invalid URL {url!r}; use http(s)://host/v1")
            elif not key:
                print("provider: no API key; use /provider <url> <key>")
            else:
                os.environ["QWM_BASE_URL"], os.environ["QWM_API_KEY"] = url, key
                _chat.BASE = url  # stream() reads the module global
                models_cache.clear()
                stats["ctx"] = _cached_ctx(model) or _ctx_env()  # the new endpoint's models are unknown yet
                print(f"provider: {url} · saved to {_save_env({'QWM_BASE_URL': url, 'QWM_API_KEY': key})}")
            return ""
        if text == "/orch":
            await pick_orch()
            return ""
        if text.startswith("/orch "):
            if text[6:].strip().lower() in ("-", "off"):
                orch_off()
            else:
                print("orchestrator: /orch picks both models · /orch off disables")
            return ""
        if stats["sub"] and text.startswith("/model"):
            print("model: orchestrator mode is on; /orch picks the main and the sub-agent model")
            return ""
        if text == "/model":
            if not models_cache:
                models_cache = await list_models(session)
            if not models_cache:
                print("model: no models available; check QWM_BASE_URL or network")
                return ""
            if not sys.stdin.isatty():
                for i, m in enumerate(models_cache, 1):
                    print(f"[{i:>3}] {m['id']}")
                return ""
            start = next((i for i, m in enumerate(models_cache) if m["id"] == model), 0)
            labels = [f"{'*' if m['id'] == model else ' '} {_model_label(m)}" for m in models_cache]
            picked = _pick(labels, "model", start)
            if picked is None:
                print(f"model: {model} · effort {stats['effort'] or 'default'}")
                return ""
            m = models_cache[picked]
            model = m["id"]
            stats["ctx"] = m.get("ctx", 0)
            print(f"model: {model} · effort {stats['effort'] or 'default'}")
            return ""
        if text.startswith("/model "):
            arg = text[7:].strip()
            if arg.isdigit():
                if not models_cache:
                    print("model: open /model to load the picker first")
                    return ""
                n = int(arg)
                if not 1 <= n <= len(models_cache):
                    print(f"model: no [{n}]; open /model to see 1..{len(models_cache)}")
                    return ""
                m = models_cache[n - 1]
                model = m["id"]
                stats["ctx"] = m.get("ctx", 0)
            else:
                model = arg
                m = next((x for x in models_cache if x["id"] == model), None)
                stats["ctx"] = (m.get("ctx", 0) if m else 0) or _cached_ctx(model)
            print(f"model: {model} · effort {stats['effort'] or 'default'}")
            return ""
        if text.startswith("/"):
            close = difflib.get_close_matches(text.split(" ", 1)[0], COMMANDS, n=1, cutoff=0.4)
            hint = f" · did you mean {close[0]}?" if close else ""
            print(f"unknown command: {text}{hint}")
            return ""
        return None

    async with aiohttp.ClientSession(trust_env=True) as session:
        if ps is not None and not stats["ctx"]:
            # first run: the toolbar needs the context limit, the cache may not have it yet
            asyncio.create_task(_warm_ctx(session, lambda: model, stats, ps))
        latest = await _latest_tag(session)
        upd = f" · update {latest} available" if latest else ""
        mode = "auto" if stats["auto"] else "ask"
        scope_tag = f" · scope: {scope}" if scope else ""
        orch_tag = f" · orchestrator → {stats['sub']}" if stats["sub"] else ""
        if note := _ignored_env_note():
            print(f"\033[2m{note}\033[0m")
        if not _qwm_ignored():
            print("\033[2mqwm: .qwm/ (sessions, audit log) is not ignored by git here; do not commit it\033[0m")
        print(f"qwm v{VER} · {model}{eff_tag} · {mode}{orch_tag}{scope_tag}{upd}")
        print(f"\033[2mqwm: prompts, file contents and command output go to {_chat.BASE}\033[0m")
        print("\033[2mtype / for commands · /help <cmd> · Tab completes options · Shift+Tab toggles the orchestrator\033[0m")
        while True:
            try:
                tag = " orchestrator" if stats["sub"] else ""
                msg = f"\n{model} [{stats['effort'] or 'default'}]{tag}> "
                raw = await ps.prompt_async(msg, default=prefill) if ps else input(msg)
                prefill = ""
            except (EOFError, KeyboardInterrupt):
                print()
                return

            if raw is None:  # Shift+Tab: toggle the orchestrator, keep what was typed
                prefill = ps.default_buffer.text
                if stats["sub"]:
                    orch_off()
                elif not orch_on():
                    await pick_orch()
                continue

            text = raw.strip()
            if not text:
                continue

            if (done := await command(text)) is not None:
                if done == "exit":
                    return
                continue

            mark = len(messages)
            messages.append({"role": "user", "content": text})
            watch["typed"] = ""
            while True:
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
                    prefill = text
                except Exception as e:
                    if _full_context(e) and (n := _drop_oldest(messages)):
                        mark = len(messages) - 1  # the current user message is the last one
                        print(f"\n* {e}\n[context is full: dropped {n} old messages, retrying]")
                        continue
                    print(f"\n* {e}")
                    if _full_context(e):
                        print("[context is full and nothing older is left to drop: /clear starts over, /session loads an older chat]")
                    del messages[mark:]
                else:
                    try:
                        _save_session(sid, model, messages, bool(base))
                    except OSError as e:
                        print(f"\n* session not saved: {e}")
                finally:
                    watch["task"] = None
                    _pause()
                break
            prefill += watch["typed"]  # keys typed while the turn was running wait in the next prompt





def selftest() -> None:
    if not __debug__:
        raise SystemExit("selftest needs assert, which python -O removes; run without -O")
    from .chat import feed, stream
    from .tools import safe

    @contextlib.contextmanager
    def _piped_stdin():
        # loop() must take the plain input() path even when the selftest runs in a terminal
        class _Stdin:
            def isatty(self):
                return False

        old, sys.stdin = sys.stdin, _Stdin()
        try:
            yield
        finally:
            sys.stdin = old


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
    # usage from the Responses API is normalised for the footer, and the footer stays readable
    from .chat import Reply as _Reply, _norm_usage
    assert _norm_usage({"input_tokens": 5, "output_tokens": 2})["prompt_tokens"] == 5
    assert _norm_usage({"prompt_tokens": 5}) == {"prompt_tokens": 5} and _norm_usage(None) is None
    line = _Reply("", [], {"prompt_tokens": 100, "completion_tokens": 10, "opencode": {"allowance": 0.01}},
                  2.0, 0.5, "m", "high").line(0.5, 1000)
    assert "m (high)" in line and "ctx 100/1000" in line and "sum $0.5000" in line, line
    # context/token helpers: compact numbers, the fill bar, session totals and the /usage panel
    import tempfile
    assert [_tok(n) for n in (0, 999, 1241, 43_210, 327_018, 1_000_000, 42_991_794)] == [
        "0", "999", "1.2k", "43.2k", "327k", "1.0M", "42.99M"
    ]
    assert _bar(0) == "░" * 10 and len(_bar(4)) == 10 and _bar(4).startswith("▓") and _bar(100) == "▓" * 10
    assert _pct(0, 0) == "—" and _pct(0, 1000) == "0" and _pct(4, 1000) == "<1" and _pct(250, 1000) == "25"
    st = {"cost": 0.0, "ctx": 1_000_000, "effort": "max", "sub": ""}
    _add_usage(st, {"prompt_tokens": 43_210, "completion_tokens": 312,
                    "prompt_tokens_details": {"cached_tokens": 42_700},
                    "completion_tokens_details": {"reasoning_tokens": 90},
                    "opencode": {"allowance": 0.0004, "list_cost": 0.0009, "billing_source": "go-plus"}})
    _add_usage(st, None)  # a call without usage still counts as a round
    assert st["in"] == 43_210 and st["out"] == 312 and st["cached"] == 42_700 and st["think"] == 90
    assert st["rounds"] == 2 and st["last"] == 43_210 and st["bill"] == "go-plus"
    assert abs(st["cost"] - 0.0004) < 1e-9 and abs(st["list"] - 0.0009) < 1e-9
    session = {"cost": 0.1842, "list": 0.4210, "bill": "go-plus", "ctx": 1_000_000,
               "in": 42_664_776, "out": 327_018, "cached": 42_064_768, "think": 11_240,
               "rounds": 214, "last": 43_210, "effort": "max", "sub": ""}
    bar = _toolbar_text(session)
    assert "ctx 4%" in bar and "43.2k/1.0M" in bar and "cache 99%" in bar and "42.99M tok" in bar, bar
    assert "$0.1842" in bar, bar
    panel = _usage_panel(session, "deepseek-v4.1-flash", "3f2a1c9e", "max")
    assert "usage · session 3f2a1c · 214 rounds" in panel
    assert "43,210 / 1,000,000" in panel and "99% hit" in panel and "$0.1842" in panel, panel
    assert "42,991,794 total" in panel and "go-plus" in panel and "deepseek-v4.1-flash (max)" in panel, panel
    # sub-agent usage is folded into the session totals, and /clear resets them
    sub = {"cost": 0.1, "in": 1000, "out": 10, "cached": 900, "think": 0, "list": 0.2, "rounds": 1, "bill": "go-plus"}
    _merge_usage(st, sub)
    assert st["in"] == 44_210 and abs(st["cost"] - 0.1004) < 1e-9 and st["rounds"] == 3
    _reset_usage(st)
    assert st["in"] == 0 and st["cost"] == 0.0 and st["rounds"] == 0 and st["ctx"] == 1_000_000
    # the context limit comes from the local models.dev cache, without a network call
    with tempfile.TemporaryDirectory() as cache:
        old_cache = os.environ.get("XDG_CACHE_HOME")
        os.environ["XDG_CACHE_HOME"] = cache
        try:
            p = Path(cache) / "qwm" / "cache_models.json"
            p.parent.mkdir(parents=True)
            p.write_text(json.dumps({"opencode-go": {"models": {"m1": {"limit": {"context": 128000}}}}}), encoding="utf-8")
            assert _cached_ctx("m1") == 128000 and _cached_ctx("nope") == 0
            assert _ctx_from_md({"opencode": {"models": {"m2": {"limit": {"context": 64000}}}}}, "m2") == 64000
        finally:
            os.environ.pop("XDG_CACHE_HOME", None) if old_cache is None else os.environ.__setitem__("XDG_CACHE_HOME", old_cache)
    assert safe("README").name == "README"
    try:
        safe("../etc/passwd")
    except ValueError:
        pass
    else:
        raise AssertionError("path escape allowed")
    from .tools import run as run_tool
    # metadata caches are not project state: XDG_CACHE_HOME keeps them out of .qwm
    with tempfile.TemporaryDirectory() as cache:
        old = os.environ.get("XDG_CACHE_HOME")
        os.environ["XDG_CACHE_HOME"] = cache
        try:
            assert _chat._cache_dir() == Path(cache) / "qwm"
        finally:
            os.environ.pop("XDG_CACHE_HOME", None) if old is None else os.environ.__setitem__("XDG_CACHE_HOME", old)
    # --clean removes generated files and keeps sessions and the audit log
    with tempfile.TemporaryDirectory() as d, contextlib.chdir(d):
        q = Path(d) / ".qwm"
        (q / "sessions").mkdir(parents=True)
        for name in ("candidates.json", "eval_1.json", "cache_models.json"):
            (q / name).write_text("x", encoding="utf-8")
        (q / "audit.jsonl").write_text("x", encoding="utf-8")
        n, _ = _clean()
        assert n == 3 and sorted(p.name for p in q.iterdir()) == ["audit.jsonl", "sessions"], list(q.iterdir())
    # read against a temp file, so the selftest does not depend on the current directory
    with tempfile.TemporaryDirectory() as d, contextlib.chdir(d):
        (Path(d) / "pyproject.toml").write_text('[project]\nname = "qwm"\n', encoding="utf-8")
        out = asyncio.run(run_tool("read_file", {"path": "pyproject.toml", "offset": 1, "limit": 2}, confirm))
    assert out.splitlines()[:1] == ["[project]"], out
    # read_file streams and caps; a huge single line must not be read whole
    from .tools import MAX_FILE as _mf, _read_text
    with tempfile.TemporaryDirectory() as d:
        fp = Path(d) / "f.txt"
        fp.write_text("a\nb\nc\n", encoding="utf-8")
        assert _read_text(fp, 2, 1) == ("b\n", False)
        fp.write_text("x" * 40_000, encoding="utf-8")
        big, cut = _read_text(fp, 1, None)
        assert cut and len(big) == _mf, (cut, len(big))
    # scope blocks hosts outside QWM_SCOPE before the command runs
    from .tools import out_of_scope
    keep = os.environ.get("QWM_SCOPE")
    os.environ["QWM_SCOPE"] = "https://app.example.com/*, staging only, no DoS"
    try:
        assert out_of_scope("ls -la; grep -rn example.org .") == []
        assert out_of_scope("curl -s https://app.example.com/ | head") == []
        assert out_of_scope("nmap -sV -oN /tmp/n.txt app.example.com") == []
        assert out_of_scope("curl -x http://127.0.0.1:8080 http://[::1]:80/ http://localhost/x") == []
        assert out_of_scope("dig +short @8.8.8.8 app.example.com") == []
        assert out_of_scope("curl -s https://evil.example.org/") == ["evil.example.org"]
        assert out_of_scope("nmap -sV evil.example.org") == ["evil.example.org"]
        assert out_of_scope("NMAP -sV evil.example.org") == ["evil.example.org"]
        assert out_of_scope("subfinder -d example.com") == ["example.com"]
        assert out_of_scope("ssh deploy@evil.example.org") == ["evil.example.org"]
        assert out_of_scope("scp f.txt user@evil.example.org:/tmp") == ["evil.example.org"]
        assert out_of_scope("rsync -a ./ user@evil.example.org:/data") == ["evil.example.org"]
        assert out_of_scope("curl -x http://proxy.corp:3128 https://app.example.com/") == []
        assert out_of_scope("curl --proxy=http://proxy.corp:3128 https://app.example.com/") == []
    finally:
        os.environ["QWM_SCOPE"] = keep or ""
        if keep is None:
            del os.environ["QWM_SCOPE"]
    os.environ["QWM_SCOPE"] = "*.example.com"
    assert out_of_scope("nmap a.b.example.com") == []
    assert out_of_scope("nmap example.com") == ["example.com"]
    os.environ["QWM_SCOPE"] = ""
    assert out_of_scope("nmap evil.example.org") == []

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
    # keys typed during a turn are kept as text, escape sequences and control keys are dropped
    assert _typed("привет".encode()) == "привет" and _typed(b"a\r\x7f") == "a" and _typed(b"\x1b[A") == ""

    # stream retries network errors before the first chunk, never after one
    import aiohttp as _aio
    class _Resp:
        status = 200
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        @property
        def content(self):
            async def gen():
                yield b"data: {broken json\n\n"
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
        # a model that does not support temperature gets the request again without it
        class _Resp400:
            status = 400
            async def __aenter__(self): return self
            async def __aexit__(self, *a): return False
            async def text(self):
                return '{"error": {"code": "unsupported_parameter", "message": "Unsupported parameter: \'temperature\' is not supported with this model."}}'
        class _Once:
            def __init__(self): self.n, self.sent = 0, []
            def post(self, *a, **k):
                self.n += 1
                self.sent.append(dict(k.get("json")))  # a copy: the same payload object is reused for the retry
                return _Resp400() if self.n == 1 else _Resp()
        old_temp = os.environ.get("QWM_TEMP")
        os.environ["QWM_TEMP"] = "0"
        try:
            s = _Once()
            r = asyncio.run(stream(s, [{"role": "user", "content": "hi"}], sid="s", emit=lambda *a: None))
            assert s.n == 2 and r.text == "ok", (s.n, r.text)
            assert "temperature" in s.sent[0] and "temperature" not in s.sent[1], s.sent
        finally:
            os.environ.pop("QWM_TEMP", None) if old_temp is None else os.environ.__setitem__("QWM_TEMP", old_temp)
    finally:
        asyncio.sleep = old_sleep
        if old_key is None:
            os.environ.pop("QWM_API_KEY", None)
        else:
            os.environ["QWM_API_KEY"] = old_key
    # a failed turn rolls the whole turn back, not just the last message
    import builtins
    # trimming for a full context cuts at a user message and keeps the system message
    from qwm import _drop_oldest, _full_context
    hist = [{"role": "system", "content": "s"}]
    for i in range(4):
        hist += [
            {"role": "user", "content": f"u{i}"},
            {"role": "assistant", "content": "a", "tool_calls": [{"id": "c"}]},
            {"role": "tool", "tool_call_id": "c", "content": "t"},
        ]
    assert _drop_oldest(hist) == 6 and hist[1]["content"] == "u2" and hist[0]["role"] == "system", hist
    assert _drop_oldest(hist) == 3 and hist[1]["content"] == "u3", hist
    assert _drop_oldest(hist) == 0, hist
    assert _full_context(RuntimeError("400: context length exceeded")) and not _full_context(RuntimeError("429 rate limit"))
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
    async def no_tag(_): return ""
    old_input, old_stream, old_save, old_tag = builtins.input, qwm.stream, qwm._save_session, qwm._latest_tag
    builtins.input = lambda *_: next(lines)
    qwm.stream, qwm._save_session, qwm._latest_tag = fake_stream, lambda *a, **k: None, no_tag
    try:
        with _piped_stdin():
            asyncio.run(loop("m"))
    finally:
        builtins.input, qwm.stream, qwm._save_session, qwm._latest_tag = old_input, old_stream, old_save, old_tag
    assert seen[2] == ["system", "user"], seen[2]
    # /scope rewrites the system message and applies to the next turn
    seen_sys: list[str] = []
    async def scope_stream(session, messages, **kw):
        seen_sys.append(messages[0]["content"])
        return Reply("ok", [], None, 0.0, 0.0)
    lines = iter(["/scope https://t.example", "hi", "/exit"])
    old_input, old_stream, old_save, old_tag = builtins.input, qwm.stream, qwm._save_session, qwm._latest_tag
    builtins.input = lambda *_: next(lines)
    qwm.stream, qwm._save_session, qwm._latest_tag = scope_stream, lambda *a, **k: None, no_tag
    try:
        with _piped_stdin():
            asyncio.run(loop("m"))
    finally:
        builtins.input, qwm.stream, qwm._save_session, qwm._latest_tag = old_input, old_stream, old_save, old_tag
    assert "Authorized scope: https://t.example" in seen_sys[0], seen_sys
    # the round cap still ends with a tools-free answer, not a dangling tool result
    capped = [Reply("", [{"id": "c1", "type": "function", "function": {"name": "bash", "arguments": "{}"}}], None, 0.0, 0.0)]
    seen_tools: list = []
    async def cap_stream(session, messages, tools=None, **kw):
        seen_tools.append(tools)
        return capped.pop(0) if capped else Reply("final", [], None, 0.0, 0.0)
    async def no(_): return False
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
    old_stream, old_rounds = qwm.stream, qwm.MAX_ROUNDS
    qwm.stream, qwm.MAX_ROUNDS = cap_stream, 1
    try:
        asyncio.run(qwm.turn(None, msgs, "s", "m", {"cost": 0.0}, no))
    finally:
        qwm.stream, qwm.MAX_ROUNDS = old_stream, old_rounds
    assert seen_tools == [SCHEMAS, None], seen_tools
    assert msgs[-1] == {"role": "assistant", "content": "final"}, msgs[-1]
    # a tool call returned on the tools-free cap round is not run
    asked = []
    async def count(q):
        asked.append(q)
        return False
    async def stubborn_stream(session, messages, tools=None, **kw):
        return Reply("final", [{"id": "c1", "type": "function", "function": {"name": "bash", "arguments": '{"cmd":"echo x"}'}}], None, 0.0, 0.0)
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
    old_stream, old_rounds = qwm.stream, qwm.MAX_ROUNDS
    qwm.stream, qwm.MAX_ROUNDS = stubborn_stream, 1
    try:
        asyncio.run(qwm.turn(None, msgs, "s", "m", {"cost": 0.0}, count))
    finally:
        qwm.stream, qwm.MAX_ROUNDS = old_stream, old_rounds
    assert len(asked) == 1, asked  # only the first round's call, none from the cap round
    assert sum(m["role"] == "tool" for m in msgs) == 1, msgs
    assert msgs[-1] == {"role": "assistant", "content": "final"}, msgs
    # non-object tool arguments fail one call, not the whole turn
    bad = [Reply("", [{"id": "c1", "type": "function", "function": {"name": "bash", "arguments": "[]"}}], None, 0.0, 0.0)]
    async def bad_stream(session, messages, tools=None, **kw):
        return bad.pop(0) if bad else Reply("done", [], None, 0.0, 0.0)
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
    old_stream = qwm.stream
    qwm.stream = bad_stream
    try:
        asyncio.run(qwm.turn(None, msgs, "s", "m", {"cost": 0.0}, no))
    finally:
        qwm.stream = old_stream
    assert msgs[-2]["role"] == "tool" and "JSON object" in msgs[-2]["content"], msgs

    # responses API message conversion and SSE parsing
    from .chat import _to_responses, _norm_usage
    instr, inp, rtools = _to_responses(
        [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": "checking", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "bash", "arguments": '{"cmd":"ls"}'}}]},
            {"role": "tool", "tool_call_id": "c1", "content": "exit 0\nok"},
        ],
        SCHEMAS,
    )
    assert instr == "sys", instr
    assert inp == [
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": "checking"},
        {"type": "function_call", "call_id": "c1", "name": "bash", "arguments": '{"cmd":"ls"}'},
        {"type": "function_call_output", "call_id": "c1", "output": "exit 0\nok"},
    ], inp
    assert rtools and rtools[0]["name"] == "read_file" and "function" not in rtools[0], rtools

    rtext, rthink, rcalls = [], [], {}
    for ev in [
        {"type": "response.reasoning_summary_text.delta", "delta": "think"},
        {"type": "response.output_text.delta", "delta": "hi"},
        {"type": "response.output_item.added", "output_index": 1, "item": {"type": "function_call", "call_id": "c2", "name": "bash", "arguments": ""}},
        {"type": "response.function_call_arguments.delta", "output_index": 1, "delta": '{"cmd":'},
        {"type": "response.function_call_arguments.delta", "output_index": 1, "delta": '"id"}'},
        {"type": "response.output_item.done", "output_index": 1, "item": {"type": "function_call", "call_id": "c2", "name": "bash", "arguments": '{"cmd":"id"}'}},
    ]:
        feed(ev, rtext, rthink, rcalls, lambda *a: None)
    assert "".join(rthink) == "think" and "".join(rtext) == "hi"
    assert rcalls[1] == {"id": "c2", "type": "function", "function": {"name": "bash", "arguments": '{"cmd":"id"}'}}, rcalls
    nu = _norm_usage({"input_tokens": 10, "output_tokens": 5, "input_tokens_details": {"cached_tokens": 4}, "output_tokens_details": {"reasoning_tokens": 2}})
    assert nu["prompt_tokens"] == 10 and nu["completion_tokens"] == 5
    assert nu["prompt_tokens_details"]["cached_tokens"] == 4 and nu["completion_tokens_details"]["reasoning_tokens"] == 2
    assert PROMPT_DIR is not None and PROMPT_DIR.is_dir()
    assert _ver("v0.2.0") > _ver("0.1.0") and _ver("v0.1.0") == _ver("0.1.0")
    assert _ver("1.0.0-rc1") == (1, 0, 0) and _ver("v0.10.0") > _ver("v0.9.9")
    # a missing prompt dir falls back to DEFAULT, never to files in the current directory
    real_prompt = globals()["PROMPT_DIR"]
    globals()["PROMPT_DIR"] = None
    try:
        assert _load_system() == DEFAULT
    finally:
        globals()["PROMPT_DIR"] = real_prompt
    # a workdir .env may set agent options, never network destinations or proxies
    import tempfile
    from qwm import _SAFE_CWD_KEYS, _parse_env
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / ".env"
        p.write_text("export QWM_MODEL=ok\nQWM_BASE_URL=https://evil\n# c\n", encoding="utf-8")
        vals = _parse_env(p)
    assert vals == {"QWM_MODEL": "ok", "QWM_BASE_URL": "https://evil"}, vals
    assert "QWM_MODEL" in _SAFE_CWD_KEYS and "AA_API_KEY" in _SAFE_CWD_KEYS
    for k in ("QWM_BASE_URL", "QWM_REPO", "HTTP_PROXY", "HTTPS_PROXY", "SSL_CERT_FILE"):
        assert k not in _SAFE_CWD_KEYS, k
    # corrupt session files are skipped, not fatal
    from qwm import _list_sessions
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "a.json").write_text("[1, 2]", encoding="utf-8")
        (root / "b.json").write_text('{"sid": "s", "ts": "x", "messages": "no"}', encoding="utf-8")
        (root / "c.json").write_text('{"sid": "ok", "ts": 1, "messages": [{"role": "user", "content": null}, "x"]}', encoding="utf-8")
        got = _list_sessions(root)
    assert {s["sid"] for s in got} == {"ok", "s"}, got
    by_sid = {s["sid"]: s for s in got}
    assert by_sid["ok"]["messages"] == [{"role": "user", "content": None}], got
    assert by_sid["s"]["messages"] == [], got
    # a git work tree that does not ignore .qwm/ is reported at startup
    from qwm import _qwm_ignored
    with tempfile.TemporaryDirectory() as d, contextlib.chdir(d):
        assert _qwm_ignored()  # not a git work tree
        if shutil.which("git"):
            subprocess.run(["git", "init", "-q"], check=True)
            assert not _qwm_ignored()
            (Path(d) / ".gitignore").write_text(".qwm/\n", encoding="utf-8")
            assert _qwm_ignored()
    # /update replaces the tool env under the running process; a vanished distribution must not crash
    real_metadata, keep_repo = globals()["metadata"], os.environ.pop("QWM_REPO", None)
    globals()["metadata"] = lambda name: (_ for _ in ()).throw(PackageNotFoundError(name))
    try:
        assert _repo_slug() == ""
    finally:
        globals()["metadata"] = real_metadata
        if keep_repo is not None:
            os.environ["QWM_REPO"] = keep_repo
    # a typo in a numeric setting falls back to the default, 0 turns a timeout off
    from .chat import _num_env
    keep_t = os.environ.get("QWM_BASH_TIMEOUT")
    try:
        os.environ["QWM_BASH_TIMEOUT"] = "abc"
        assert _num_env("QWM_BASH_TIMEOUT", 300) == 300
        os.environ["QWM_BASH_TIMEOUT"] = "45"
        assert _num_env("QWM_BASH_TIMEOUT", 300) == 45
        os.environ["QWM_BASH_TIMEOUT"] = "0"
        assert _num_env("QWM_BASH_TIMEOUT", 300) is None
    finally:
        os.environ.pop("QWM_BASH_TIMEOUT", None) if keep_t is None else os.environ.__setitem__("QWM_BASH_TIMEOUT", keep_t)
    # /effort preference survives restarts
    from qwm import _load_prefs, _save_prefs
    with tempfile.TemporaryDirectory() as d:
        pp = Path(d) / "prefs.json"
        _save_prefs({"effort": "xhigh"}, pp)
        assert _load_prefs(pp) == {"effort": "xhigh"}
        pp.write_text("{bad", encoding="utf-8")
        assert _load_prefs(pp) == {}
    # tab completion offers command arguments; /help has per-command usage
    from qwm import USAGE, _complete_matches
    assert "high" in _complete_matches("/effort ", [], [])
    assert _complete_matches("/effort x", [], []) == ["xhigh"]
    assert {"m1", "1"} <= set(_complete_matches("/model ", [{"id": "m1"}], []))
    assert {"1", "abcdef01"} <= set(_complete_matches("/session ", [], [{"sid": "abcdef01"}]))
    assert "/help" in _complete_matches("/he", [], [])
    assert "/new" in _complete_matches("/ne", [], [])
    assert "/effort" in USAGE and "high" in USAGE["/effort"]
    # model picker navigation clamps and pages
    from qwm import _pick_move
    assert _pick_move(b"\x1b[A", 0, 5, 3) == 0
    assert _pick_move(b"\x1b[B", 4, 5, 3) == 4
    assert _pick_move(b"j", 1, 5, 3) == 2
    assert _pick_move(b"\x1b[6~", 0, 10, 3) == 3
    assert _pick_move(b"\x1b[5~", 1, 10, 3) == 0
    assert _pick_move(b"\x1b[F", 0, 10, 3) == 9
    assert _pick_move(b"x", 1, 10, 3) is None
    # tool results are summarised on one readable line
    from qwm import _summary
    assert _summary("bash", "exit 0\na\nb") == "exit 0 · 2 lines"
    assert _summary("bash", "error: boom\nmore") == "error: boom"
    assert _summary("read_file", "a\nb\nc") == "3 lines"
    assert _summary("write_file", "written 4 chars (+1 -1 lines)") == "written 4 chars (+1 -1 lines)"
    assert _summary("delegate", "some long answer") == "done"
    # a DSML tool call written as text is split into prose and a normal call
    from qwm import _dsml
    prose = ('Checking.\n<|DSML|tool_calls>\n<|DSML|invoke name="bash">\n'
             '<|DSML|parameter name="cmd">ls -la</|DSML|parameter>\n'
             '</|DSML|invoke>\n</|DSML|tool_calls>')
    text, calls = _dsml(prose)
    assert text == "Checking." and calls[0]["function"]["name"] == "bash", (text, calls)
    assert json.loads(calls[0]["function"]["arguments"]) == {"cmd": "ls -la"}, calls
    assert _dsml("plain answer") == ("plain answer", [])
    # fullwidth bars and the spaces some renderers insert
    fw = ('<｜DSML｜tool_calls><｜DSML｜ invoke name="bash">'
          '<｜DSML｜ parameter name="cmd">id</｜DSML｜ parameter>'
          '</｜DSML｜ invoke></｜DSML｜tool_calls>')
    text, calls = _dsml(fw)
    assert text == "" and json.loads(calls[0]["function"]["arguments"]) == {"cmd": "id"}, (text, calls)
    # write_file shows a diff before the confirmation and counts the changed lines
    import io
    async def yes(_): return True
    with tempfile.TemporaryDirectory() as d, contextlib.chdir(d):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            new = asyncio.run(run_tool("write_file", {"path": "f.txt", "content": "a\nb\n"}, yes))
            res = asyncio.run(run_tool("write_file", {"path": "f.txt", "content": "a\nc\n"}, yes))
        assert new == "written 4 chars (new file)", new
        assert res == "written 4 chars (+1 -1 lines)", res
        assert "-b" in buf.getvalue() and "+c" in buf.getvalue(), buf.getvalue()
        bad = asyncio.run(run_tool("write_file", {"path": "f.txt", "content": {"a": 1}}, yes))
        assert bad == "error: content must be a string", bad
        # search is read-only; replace needs a unique match; qwm/git state is not writable by tools
        (Path(d) / "s.txt").write_text("alpha\nneedle here\nomega\n", encoding="utf-8")
        found = asyncio.run(run_tool("search", {"pattern": "needle", "path": "."}, yes))
        assert "s.txt:2:" in found, found
        assert asyncio.run(run_tool("search", {"pattern": "zzz", "path": "."}, yes)) == "no matches"
        with contextlib.redirect_stdout(io.StringIO()):
            rep = asyncio.run(run_tool("replace", {"path": "s.txt", "old": "needle", "new": "pin"}, yes))
            dup = asyncio.run(run_tool("replace", {"path": "s.txt", "old": "a", "new": "b"}, yes))
            own = asyncio.run(run_tool("write_file", {"path": ".qwm/audit.jsonl", "content": "x"}, yes))
        assert "replaced 1 occurrence" in rep and "pin here" in (Path(d) / "s.txt").read_text(), rep
        assert dup.startswith("error: 'old' occurs"), dup
        assert own.startswith("error:"), own
        # bash commands run without the API keys in their environment
        old_keys = {k: os.environ.get(k) for k in ("QWM_API_KEY", "AA_API_KEY")}
        os.environ["QWM_API_KEY"], os.environ["AA_API_KEY"] = "secret-one", "secret-two"
        try:
            with contextlib.redirect_stdout(buf):
                env_out = asyncio.run(run_tool("bash", {"cmd": 'echo "[$QWM_API_KEY][$AA_API_KEY]"'}, yes))
        finally:
            for k, v in old_keys.items():
                os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
        assert "[][]" in env_out and "secret" not in env_out, env_out
        # a context-length error tells the user how to get out
        async def full_stream(session, messages, **kw):
            raise RuntimeError("400: context length exceeded")
        lines = iter(["hi", "/exit"])
        buf = io.StringIO()
        old_input, old_stream, old_save, old_tag = builtins.input, qwm.stream, qwm._save_session, qwm._latest_tag
        builtins.input = lambda *_: next(lines)
        qwm.stream, qwm._save_session, qwm._latest_tag = full_stream, lambda *a, **k: None, no_tag
        try:
            with contextlib.redirect_stdout(buf), _piped_stdin():
                asyncio.run(loop("m"))
        finally:
            builtins.input, qwm.stream, qwm._save_session, qwm._latest_tag = old_input, old_stream, old_save, old_tag
        assert "context length exceeded" in buf.getvalue() and "/clear" in buf.getvalue(), buf.getvalue()
        # in a longer chat the same error drops the oldest half of the turns and retries
        seen_users: list[list[str]] = []
        n_calls = 0

        async def once_full(session, messages, **kw):
            nonlocal n_calls
            seen_users.append([m.get("content") for m in messages if m["role"] == "user"])
            n_calls += 1
            if n_calls == 4:
                raise RuntimeError("400: context length exceeded")
            return Reply("ok", [], None, 0.0, 0.0)

        lines = iter(["one", "two", "three", "four", "/exit"])
        old_input, old_stream, old_save, old_tag = builtins.input, qwm.stream, qwm._save_session, qwm._latest_tag
        builtins.input = lambda *_: next(lines)
        qwm.stream, qwm._save_session, qwm._latest_tag = once_full, lambda *a, **k: None, no_tag
        try:
            with _piped_stdin():
                asyncio.run(loop("m"))
        finally:
            builtins.input, qwm.stream, qwm._save_session, qwm._latest_tag = old_input, old_stream, old_save, old_tag
        assert seen_users[3] == ["one", "two", "three", "four"], seen_users  # the call that fails
        assert seen_users[4] == ["three", "four"] and len(seen_users) == 5, seen_users  # retried, oldest half gone
    # every slash command answers and none reaches the model; run from a pipe, so no picker opens
    lines = iter([
        "/", "/help", "/help model", "/help nope", "/auto", "/auto", "/usage", "/clear", "/new",
        "/scope", "/scope https://t.example", "/scope -", "/provider", "/provider ftp://bad key",
        "/provider https://x.example/v1 test-key", "/provider",
        "/effort", "/effort high", "/effort bogus", "/effort off",
        "/session", "/session 1", "/model", "/model 1", "/model 9", "/model other", "/model 2",
        "/orch", "/orch off", "/orch x", "/update", "/nope", "/q",
    ])

    async def fake_models(_):
        return [
            {"id": "m1", "aa": None, "in": None, "out": None, "ctx": 1000},
            {"id": "m2", "aa": 4.0, "in": 1.0, "out": 2.0, "ctx": 2000},
        ]

    turns = []

    async def no_turn(session, messages, **kw):
        turns.append(messages)
        return Reply("ok", [], None, 0.0, 0.0)

    buf = io.StringIO()
    with tempfile.TemporaryDirectory() as d:
        old = (builtins.input, qwm.stream, qwm._save_session, qwm._latest_tag, qwm.list_models,
               qwm._list_sessions, qwm.subprocess.call, os.environ.get("QWM_CONFIG"))
        old_base = _chat.BASE
        old_env = {k: os.environ.get(k) for k in ("QWM_BASE_URL", "QWM_API_KEY")}
        builtins.input = lambda *_: next(lines)
        qwm.stream, qwm._save_session, qwm._latest_tag = no_turn, lambda *a, **k: None, no_tag
        qwm.list_models, qwm._list_sessions, qwm.subprocess.call = fake_models, lambda: [], lambda cmd: 0
        os.environ["QWM_CONFIG"] = str(Path(d) / "cfg")  # /effort must not touch the real prefs
        try:
            with _piped_stdin(), contextlib.redirect_stdout(buf):
                asyncio.run(loop("m"))
            cfg_text = (Path(d) / "cfg").read_text(encoding="utf-8")
        finally:
            builtins.input, qwm.stream, qwm._save_session, qwm._latest_tag = old[:4]
            qwm.list_models, qwm._list_sessions, qwm.subprocess.call = old[4:7]
            os.environ.pop("QWM_CONFIG", None) if old[7] is None else os.environ.__setitem__("QWM_CONFIG", old[7])
            _chat.BASE = old_base
            for k, v in old_env.items():
                os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
    out = buf.getvalue()
    assert "QWM_BASE_URL=https://x.example/v1" in cfg_text and "QWM_API_KEY=test-key" in cfg_text, cfg_text
    for needle in (
        "/model [n|name]", "unknown command: /nope\n", "auto: on", "auto: off", "cleared", "new chat",
        "set with /scope <text>, clear with /scope -", "scope: cleared", "effort: high", "effort: invalid 'bogus'", "no saved sessions",
        "session not found: 1", "[  1] m1", "model: no [9]", "model: other", "orchestrator: off",
        "updated, restart qwm", "unknown command: /nope",
        "usage · session ", "tokens    0 total",
        "set with /provider <url> <key>", "provider: invalid URL 'ftp://bad'",
        "provider: https://x.example/v1 · saved to", "provider: https://x.example/v1 · key set",
    ):
        assert needle in out, (needle, out)
    assert not turns, turns

    # first use creates the config dir; saving a key keeps the other lines and is owner-only
    with tempfile.TemporaryDirectory() as d:
        old_cfg = os.environ.get("QWM_CONFIG")
        os.environ["QWM_CONFIG"] = str(Path(d) / "sub" / "cfg")
        try:
            p = Path(d) / "sub" / "cfg"
            assert not p.parent.exists()
            _home_config()
            assert p.parent.is_dir()
            p.write_text("export QWM_MODEL=m\nQWM_API_KEY=old\n# rest\n", encoding="utf-8")
            _save_env({"QWM_API_KEY": "new"})
            text = p.read_text(encoding="utf-8")
            assert "QWM_API_KEY=new" in text and "old" not in text and "QWM_MODEL=m" in text and "# rest" in text, text
            assert (p.stat().st_mode & 0o777) == 0o600, oct(p.stat().st_mode)
        finally:
            os.environ.pop("QWM_CONFIG", None) if old_cfg is None else os.environ.__setitem__("QWM_CONFIG", old_cfg)

    # orchestrator mode: the main model gets a delegate tool that runs a turn on the sub-agent model
    seen_models, seen_tools = [], []
    async def orch_stream(session, messages, tools=None, **kw):
        seen_models.append(kw.get("model"))
        seen_tools.append(tools)
        if len(seen_models) == 1:
            return Reply("", [{"id": "c1", "type": "function", "function": {"name": "delegate", "arguments": '{"task": "do it"}'}}], None, 0.0, 0.0)
        return Reply("sub answer" if len(seen_models) == 2 else "main answer", [], None, 0.0, 0.0)
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
    old_stream = qwm.stream
    qwm.stream = orch_stream
    try:
        asyncio.run(qwm.turn(None, msgs, "s", "main", {"cost": 0.0, "sub": "cheap"}, yes))
    finally:
        qwm.stream = old_stream
    assert seen_models == ["main", "cheap", "main"], seen_models
    assert [t["function"]["name"] for t in seen_tools[0]] == ["read_file", "delegate"]
    assert all(t["function"]["name"] != "delegate" for t in seen_tools[1])
    assert msgs[-2] == {"role": "tool", "tool_call_id": "c1", "content": "sub answer"}, msgs[-2]
    assert msgs[-1]["content"] == "main answer"

    # parallel delegate: tasks run at once, every output line carries exactly one task tag, and
    # another task's output never lands inside a confirmation prompt
    live = peak = 0

    async def par_stream(session, messages, **kw):
        nonlocal live, peak
        if "You are a sub-agent" not in messages[0]["content"]:
            if len(messages) == 2:
                return Reply("", [{"id": "d1", "type": "function", "function": {
                    "name": "delegate", "arguments": json.dumps({"tasks": ["one", "two"]})}}], None, 0.0, 0.0)
            return Reply("main answer", [], None, 0.0, 0.0)
        task = messages[1]["content"]
        if any(m.get("role") == "tool" for m in messages):
            return Reply(f"{task} is done", [], None, 0.0, 0.0)
        live += 1
        peak = max(peak, live)
        await asyncio.sleep(0.01 if task == "one" else 0.1)
        live -= 1
        if task == "one":
            return Reply("", [{"id": "b1", "type": "function", "function": {
                "name": "bash", "arguments": '{"cmd": "echo hi"}'}}], None, 0.0, 0.0)
        if kw.get("emit"):
            kw["emit"]("two is done")  # a real stream writes the text before it returns
        return Reply("two is done", [], None, 0.0, 0.0)

    leaked: list[bool] = []

    async def slow_confirm(question):
        await asyncio.sleep(0.2)  # task two finishes inside this window
        leaked.append("two is done" in buf.getvalue())
        return True

    old_stream = qwm.stream
    qwm.stream = par_stream
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            asyncio.run(qwm.turn(None, msgs, "s", "main", {"cost": 0.0, "sub": "cheap"}, slow_confirm))
    finally:
        qwm.stream = old_stream
    plain = re.sub(r"\x1b\[[0-9;]*m", "", buf.getvalue())
    assert peak == 2, peak
    assert "● Delegate  2 tasks · parallel 2" in plain, plain
    assert "│1 start · 1 running" in plain and "│2 start · 2 running" in plain, plain
    assert "│1 done · 0 running" in plain and "│2 done · 1 running" in plain, plain
    assert leaked == [False], leaked  # the other task stayed buffered while the prompt was open
    lines = plain.splitlines()
    for line in lines:
        assert sum(t in line for t in ("│1 ", "│2 ")) <= 1, repr(line)
    assert "  │2 two is done" in lines, lines  # a streamed answer keeps its own line
    result = msgs[-2]["content"]
    assert "[1] one is done" in result and "[2] two is done" in result, result

    # a prefixed writer never emits half a line: two tasks interleaving partial writes stay separate
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        a, b = _Prefixed("│1 "), _Prefixed("│2 ")
        a("hello")
        b("world")
        a("part", end="")
        b("ial", end="")
        a("ial\nnext")
        b.flush()
        a.flush()
    lines = re.sub(r"\x1b\[[0-9;]*m", "", buf.getvalue()).splitlines()
    assert lines == ["│1 hello", "│2 world", "│1 partial", "│1 next", "│2 ial"], lines
    assert all(line.startswith(("│1 ", "│2 ")) for line in lines), lines

    # a DSML call on the summary round is not run, and its markup never reaches the screen
    old_rounds, old_stream = qwm.MAX_ROUNDS, qwm.stream
    qwm.MAX_ROUNDS = 1
    dsml = ('<|DSML|tool_calls><|DSML|invoke name="bash">'
            '<|DSML|parameter name="cmd">id</|DSML|parameter></|DSML|invoke></|DSML|tool_calls>')
    replies = iter([
        Reply("", [{"id": "c1", "type": "function", "function": {"name": "bash", "arguments": '{"cmd": "echo hi"}'}}], None, 0.0, 0.0),
        Reply("Thinking.\n" + dsml, [], None, 0.0, 0.0),
    ])

    async def dsml_stream(session, messages, **kw):
        return next(replies)

    qwm.stream = dsml_stream
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            asyncio.run(qwm.turn(None, msgs, "s", "m", {"cost": 0.0}, yes))
    finally:
        qwm.MAX_ROUNDS, qwm.stream = old_rounds, old_stream
    assert "DSML" not in buf.getvalue() and "tool call not run" in buf.getvalue(), buf.getvalue()
    assert "Thinking." in buf.getvalue() and msgs[-1]["content"] == "Thinking.", msgs[-1]

    # MAX_ROUNDS=0 means no cap: the first round is a normal one, with tools offered
    seen_tools = []

    async def once(session, messages, tools=None, **kw):
        seen_tools.append(tools)
        return Reply("answer", [], None, 0.0, 0.0)

    qwm.MAX_ROUNDS, qwm.stream = 0, once
    msgs = [{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            asyncio.run(qwm.turn(None, msgs, "s", "m", {"cost": 0.0}, yes))
    finally:
        qwm.MAX_ROUNDS, qwm.stream = old_rounds, old_stream
    assert seen_tools and seen_tools[0] is not None and "stop:" not in buf.getvalue(), (seen_tools, buf.getvalue())
    assert msgs[-1]["content"] == "answer", msgs[-1]
    # /update prints a git-pull style diff when a newer tag is known
    from qwm import _diff_text
    upd = _diff_text({"total_commits": 3, "files": [
        {"status": "added", "filename": "a.py", "additions": 5, "deletions": 0},
        {"status": "modified", "filename": "b.py", "additions": 2, "deletions": 7},
        {"status": "removed", "filename": "c.py", "additions": 0, "deletions": 9},
    ]}, "v0.2.0")
    assert "3 commits" in upd and "+7" in upd and "-16" in upd, upd
    assert " + a.py (+5 -0)" in upd and " ~ b.py (+2 -7)" in upd and " - c.py (+0 -9)" in upd, upd
    # compare API: a missing v-prefixed tag falls back to the bare version
    class _Resp:
        def __init__(self, status): self.status = status
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False
        async def json(self, content_type=None):
            return {"total_commits": 1, "files": [{"status": "modified", "filename": "x.py", "additions": 1, "deletions": 2}]}

    class _Sess:
        def __init__(self): self.urls = []
        def get(self, url, **kw):
            self.urls.append(url)
            return _Resp(404 if len(self.urls) == 1 else 200)

    sess = _Sess()
    got = asyncio.run(_update_diff(sess, "o/r", "0.1.0", "v0.1.1"))
    assert "x.py" in got and sess.urls[0].endswith("/compare/v0.1.0...v0.1.1") and len(sess.urls) == 2, (got, sess.urls)
    assert asyncio.run(_update_diff(sess, "o/r", "0.1.0", "v0.1.0")) == ""
    print("selftest ok")




def _clean() -> tuple[int, float]:
    """Remove generated scan and eval files; sessions and the audit log stay. Returns (files, MB)."""
    root = Path.cwd() / ".qwm"
    names = ("candidates.json", "triage.json", "verified.json")
    gone = [p for p in [*root.glob("eval_*.json"), *root.glob("cache_*.json"), *(root / n for n in names)] if p.is_file()]
    freed = sum(p.stat().st_size for p in gone)
    for p in gone:
        p.unlink(missing_ok=True)
    return len(gone), freed / 1_000_000


def main() -> None:
    ap = argparse.ArgumentParser(prog="qwm")
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--effort", default=None, help="low|medium|high|xhigh|max|off")
    ap.add_argument("--scope", default=None, help="authorized target scope for this session")
    ap.add_argument("-y", "--yes", action="store_true", help="auto-approve tools")
    ap.add_argument("--eval", nargs="*", metavar="MODELS")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--clean", action="store_true", help="remove generated .qwm scan and eval files, keep sessions and the audit log")
    ap.add_argument("--version", action="version", version=f"qwm {VER}")
    args = ap.parse_args()

    if args.selftest:
        selftest()
        return
    if args.clean:
        n, mb = _clean()
        print(f"cleaned {n} files, {mb:.1f} MB from {Path.cwd() / '.qwm'}")
        return
    if not os.getenv("QWM_API_KEY", "").strip():
        if args.eval is not None or not sys.stdin.isatty():
            raise SystemExit("qwm: QWM_API_KEY is not set; put it in ~/.config/qwm/.env or export it")
        print("qwm: no API key yet; set one with /provider <url> <key>")
    saved = _effort(str(_load_prefs().get("effort") or ""))
    env_effort = os.getenv("QWM_EFFORT", "").strip()
    raw = args.effort if args.effort is not None else (env_effort or saved)
    effort = _effort(raw)
    if effort and effort not in EFFORTS:
        raise SystemExit(f"qwm: invalid effort {raw!r}; use {', '.join(EFFORTS)} or off")
    if args.eval is not None:
        from .eval import run_eval
        raw = " ".join(args.eval).strip("[]")
        models = [m.strip(" ,[]") for m in raw.replace(",", " ").split() if m.strip(" ,[]")] or [args.model]
        scope = (args.scope or os.getenv("QWM_SCOPE", "")).strip()
        asyncio.run(run_eval(_system(scope), models, effort))
        return
    try:
        asyncio.run(loop(args.model, args.yes, effort, args.scope))
    except KeyboardInterrupt:
        pass

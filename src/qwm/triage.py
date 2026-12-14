"""Stage 2 triage: one isolated LLM call per slice candidate, strict-JSON verdict.

Reads .qwm/candidates.json, keeps only CANDIDATE verdicts in .qwm/triage.json.
Usage: python -m qwm.triage [--model M] [--effort E]
"""
import argparse, asyncio, contextlib, io, json, os, re, tempfile, uuid
from pathlib import Path

import aiohttp

from .chat import EFFORT, MODEL, Reply, _conc, _effort, _num_env, _usage_cost, stream
from .progress import Progress
from .tools import SCHEMAS, run as run_tool

READ_TOOLS = [t for t in SCHEMAS if t["function"]["name"] in ("read_file", "search")]
MAX_LOOKUPS = 3

SYSTEM = """You are a security triage agent. You see one code slice and decide whether untrusted input reaches a dangerous sink, or an authz/IDOR gap exists.
Reply with strict JSON only: no markdown, no prose, no code fences.
- Safe, unreachable, sanitized, or authorization checked: {"verdict": "DROP", "reason": "<1 short factual line>"}
- Exploitable path is realistic: {"verdict": "CANDIDATE", "vuln_type": "<type>", "source": "<file:line>", "sink": "<file:line>", "taint_path": ["step 1", "step 2"], "exploit_strategy": "<how to reproduce in a PoC>"}
When in doubt, DROP. Never invent files, lines, or data flows not in the slice."""

REQUIRED = ("vuln_type", "source", "sink", "taint_path", "exploit_strategy")


def _cap(cands: list[dict]) -> list[dict]:
    """QWM_MAX_CANDIDATES limits the spend of a run; 0 (default) means no limit."""
    n = int(_num_env("QWM_MAX_CANDIDATES", 0) or 0)
    if 0 < n < len(cands):
        print(f"cap: {len(cands)} -> {n} candidates (QWM_MAX_CANDIDATES)")
        return cands[:n]
    return cands


def _valid_cand(c: dict) -> bool:
    """A candidate that stages 3-4 can index safely; model output is untrusted."""
    fields = ("id", "file", "rule", "vuln_type", "source", "sink", "exploit_strategy")
    if not isinstance(c, dict) or not all(isinstance(c.get(k), str) and c[k] for k in fields):
        return False
    if not isinstance(c.get("line"), int):
        return False
    return isinstance(c.get("taint_path"), list) and all(isinstance(s, str) for s in c["taint_path"])


def parse_verdict(text: str) -> dict | None:
    """Parse a verdict object; tolerate surrounding prose/fences, reject anything else."""
    if not text:
        return None
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        v = json.loads(m.group(0))
    except ValueError:
        return None
    if not isinstance(v, dict) or v.get("verdict") not in ("DROP", "CANDIDATE"):
        return None
    if v["verdict"] == "DROP":
        return v if isinstance(v.get("reason"), str) else None
    if not all(k in v for k in REQUIRED):
        return None
    # model output is untrusted: later stages index these fields directly
    if not all(isinstance(v.get(k), str) for k in ("vuln_type", "source", "sink", "exploit_strategy")):
        return None
    if not isinstance(v.get("taint_path"), list) or not all(isinstance(s, str) for s in v["taint_path"]):
        return None
    return v


async def _verdict(session, cand: dict, model: str, effort: str, stream_fn=stream, stats=None, repo: Path | None = None) -> dict:
    """One fresh context per candidate; optional read-only repo lookups, then strict-JSON verdict."""
    payload = {
        "kind": cand["kind"],
        "rule": cand["rule"],
        "file_line": f"{cand['file']}:{cand['line']}",
        "callers": cand.get("callers", []),
        "code_slice": cand.get("code_slice", ""),
    }
    sys_prompt = SYSTEM + (
        f"\nYou may call read_file or search (up to {MAX_LOOKUPS} lookups) to inspect callers, "
        "middleware, or sanitizers before replying with the final JSON verdict."
        if repo is not None else ""
    )
    user = json.dumps(payload, ensure_ascii=False)
    msgs: list[dict] = [{"role": "system", "content": sys_prompt}, {"role": "user", "content": user}]

    async def _deny(_: str) -> bool:
        return False

    for rnd in range(MAX_LOOKUPS + 1):
        tools = READ_TOOLS if (repo is not None and rnd < MAX_LOOKUPS) else None
        reply = await stream_fn(
            session, msgs, tools=tools, sid=uuid.uuid4().hex, model=model, effort=effort, temp=0.0, emit=lambda *_: None,
        )
        if stats is not None:
            stats["cost"] += _usage_cost(reply.usage, reply.model)[0]
        if tools is None or not reply.calls:
            if (v := parse_verdict(reply.text)) is not None:
                return v
            break
        msgs.append({"role": "assistant", "content": reply.text or None, "tool_calls": reply.calls})
        for call in reply.calls:
            cname = call["function"]["name"]
            try:
                cargs = json.loads(call["function"]["arguments"] or "{}")
            except json.JSONDecodeError:
                res = "error: invalid JSON"
            else:
                res = (
                    await run_tool(cname, cargs, _deny, root=repo)
                    if cname in ("read_file", "search") and isinstance(cargs, dict)
                    else "error: only read_file and search are allowed in triage"
                )
            msgs.append({"role": "tool", "tool_call_id": call["id"], "content": res})
    reply = await stream_fn(
        session, msgs, tools=None, sid=uuid.uuid4().hex, model=model, effort=effort, temp=0.0, emit=lambda *_: None,
    )
    if stats is not None:
        stats["cost"] += _usage_cost(reply.usage, reply.model)[0]
    if (v := parse_verdict(reply.text)) is not None:
        return v
    return {"verdict": "DROP", "reason": "invalid_json"}


def _write(path: Path, kept: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(kept, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(path)


async def run(cands: list[dict], model: str, effort: str, out_path: Path | None = None, session=None, stream_fn=stream, repo: Path | None = None) -> list[dict]:
    own = session is None
    if own:
        session_cm = aiohttp.ClientSession(trust_env=True)
        session = await session_cm.__aenter__()
    failed, stats = 0, {"cost": 0.0}
    results: list[dict | None] = [None] * len(cands)
    progress = Progress("triage", len(cands))
    sem = asyncio.Semaphore(_conc())

    async def one(i: int, cand: dict) -> None:
        nonlocal failed
        async with sem:
            progress.start()
            try:
                v = await _verdict(session, cand, model, effort, stream_fn, stats, repo=repo)
            except Exception as e:  # one failed call must not throw away the whole run
                failed += 1
                progress.line(f"error {cand.get('id', '?')}: {e}")
                return
            finally:
                progress.finish()
            if v["verdict"] == "CANDIDATE":
                results[i] = {**cand, **v}
            # written after each decision, so a kill keeps the finished verdicts; a run that decides
            # nothing (wrong key, no network) leaves the previous file alone
            if out_path is not None:
                _write(out_path, [r for r in results if r])

    try:
        await asyncio.gather(*(one(i, c) for i, c in enumerate(cands)))
    finally:
        progress.close()
        if own:
            await session_cm.__aexit__(None, None, None)
    if out_path is not None and not cands:
        _write(out_path, [])  # nothing to triage: an old file must not stay
    kept = [r for r in results if r]
    print(f"total {len(cands)} / kept {len(kept)} / dropped {len(cands) - len(kept)} / errors {failed} · ${stats['cost']:.4f}")
    return kept


def selftest() -> None:
    good_drop = '{"verdict": "DROP", "reason": "constant path"}'
    good_cand = json.dumps({
        "verdict": "CANDIDATE", "vuln_type": "path_traversal",
        "source": "app.py:1", "sink": "app.py:3",
        "taint_path": ["arg p", "open(p)"], "exploit_strategy": "open('../canary')",
    })
    queue = [good_drop, good_cand, "not json at all", '{"verdict": "DROP", "reason": "ok on retry"}', "garbage", "still garbage"]
    calls = []

    async def fake_stream(session, messages, *, sid, model=None, effort=None, emit=None, **kw):
        calls.append((model, [m["role"] for m in messages], kw.get("tools")))
        return Reply(queue.pop(0), [], {"opencode": {"allowance": 0.01}}, 0.0, 0.0)

    cands = [
        {"id": "a", "kind": "sink", "rule": "open", "file": "app.py", "line": 3, "callers": [], "code_slice": "open(p)"},
        {"id": "b", "kind": "sink", "rule": "open", "file": "app.py", "line": 5, "callers": ["app.py:main"], "code_slice": "open(p)"},
        {"id": "c", "kind": "authz", "rule": "authz:user_id", "file": "app.py", "line": 9, "callers": [], "code_slice": "def f(user_id): ..."},
        {"id": "d", "kind": "sink", "rule": "eval", "file": "app.py", "line": 12, "callers": [], "code_slice": "eval(x)"},
    ]

    async def go():
        return await run(cands, "fake-model", "", None, session=object(), stream_fn=fake_stream)

    os.environ["QWM_CONCURRENCY"] = "1"  # the queue below is order-sensitive
    try:
        kept = asyncio.run(go())
    finally:
        os.environ.pop("QWM_CONCURRENCY", None)
    assert [k["id"] for k in kept] == ["b"], kept
    assert kept[0]["vuln_type"] == "path_traversal" and kept[0]["taint_path"]
    assert len(calls) == 6, calls  # DROP, CANDIDATE, bad+retry, bad+retry(invalid_json DROP)
    assert all(roles == ["system", "user"] for _, roles, _ in calls), calls  # fully isolated contexts
    assert all(tools is None for _, _, tools in calls), calls  # no tools: a denied tool call must not cost extra rounds
    queue.append(good_drop)
    cost = {"cost": 0.0}
    asyncio.run(_verdict(object(), cands[0], "fake-model", "", fake_stream, cost))
    assert cost["cost"] == 0.01, cost  # every call's cost is added to the run total

    assert parse_verdict(good_drop)["verdict"] == "DROP"
    assert parse_verdict("```json\n" + good_cand + "\n```")["verdict"] == "CANDIDATE"
    assert parse_verdict("prose " + good_drop + " tail") is not None
    assert parse_verdict("no json") is None
    assert parse_verdict('{"verdict": "CANDIDATE"}') is None  # missing fields
    # model output with right keys but wrong types must not reach stages 3-4
    assert parse_verdict('{"verdict": "CANDIDATE", "vuln_type": "x", "source": "a:1", "sink": "a:2", '
                         '"taint_path": "x", "exploit_strategy": "y"}') is None
    assert parse_verdict('{"verdict": "MAYBE"}') is None

    # one failed API call must not end the run, and the file must hold what was decided before it
    async def flaky_stream(session, messages, **kw):
        if '"file_line": "app.py:3"' in messages[1]["content"]:
            raise RuntimeError("429 rate limit")
        return Reply(good_cand, [], None, 0.0, 0.0)

    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "triage.json"
        kept = asyncio.run(run(cands[:2], "fake-model", "", out, session=object(), stream_fn=flaky_stream))
        saved = json.loads(out.read_text(encoding="utf-8"))
        assert [k["id"] for k in kept] == ["b"] and [k["id"] for k in saved] == ["b"], (kept, saved)

        # a run where every call fails must not overwrite the previous file
        async def dead_stream(session, messages, **kw):
            raise RuntimeError("401 unauthorized")

        kept = asyncio.run(run(cands[:2], "fake-model", "", out, session=object(), stream_fn=dead_stream))
        assert kept == [] and [k["id"] for k in saved] == ["b"], kept
        # empty input clears it
        asyncio.run(run([], "fake-model", "", out, session=object(), stream_fn=dead_stream))
        assert json.loads(out.read_text(encoding="utf-8")) == []

        # candidates run concurrently: QWM_CONCURRENCY bounds the calls in flight, results keep input order
        peak = live = 0

        async def slow_stream(session, messages, **kw):
            nonlocal peak, live
            live += 1
            peak = max(peak, live)
            await asyncio.sleep(0.05)
            live -= 1
            return Reply(good_drop, [], None, 0.0, 0.0)

        os.environ["QWM_CONCURRENCY"] = "2"
        try:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                kept = asyncio.run(run(cands, "fake-model", "", None, session=object(), stream_fn=slow_stream))
        finally:
            os.environ.pop("QWM_CONCURRENCY", None)
        assert peak == 2 and kept == [], (peak, kept)
        assert "\r" not in buf.getvalue(), repr(buf.getvalue())  # a piped run never draws the live line

        # a later candidate finishing first must not reorder the output file
        order_cands = [dict(cands[0], id="x", line=3), dict(cands[0], id="y", line=5)]

        async def order_stream(session, messages, **kw):
            if json.loads(messages[1]["content"])["file_line"].endswith(":3"):
                await asyncio.sleep(0.05)
            return Reply(good_cand, [], None, 0.0, 0.0)

        out2 = Path(d) / "order.json"
        os.environ["QWM_CONCURRENCY"] = "2"
        try:
            kept = asyncio.run(run(order_cands, "fake-model", "", out2, session=object(), stream_fn=order_stream))
        finally:
            os.environ.pop("QWM_CONCURRENCY", None)
        assert [k["id"] for k in kept] == ["x", "y"] == [k["id"] for k in json.loads(out2.read_text(encoding="utf-8"))]

        # with repo=..., triage can inspect sibling files via read_file before deciding
        repo_dir = Path(d) / "repo"
        repo_dir.mkdir()
        (repo_dir / "auth.py").write_text("def check_owner(u): return True\n", encoding="utf-8")
        tool_seen: list[str] = []

        async def lookup_stream(session, messages, tools=None, **kw):
            if not any(m["role"] == "tool" for m in messages):
                assert tools and {t["function"]["name"] for t in tools} == {"read_file", "search"}
                return Reply("", [{"id": "l1", "type": "function", "function": {
                    "name": "read_file", "arguments": '{"path": "auth.py"}'}}], None, 0.0, 0.0)
            tool_seen.append(messages[-1]["content"])
            return Reply(good_drop, [], None, 0.0, 0.0)

        res = asyncio.run(run(cands[:1], "fake-model", "", None, session=object(), stream_fn=lookup_stream, repo=repo_dir))
        assert res == [] and tool_seen and "check_owner" in tool_seen[0], (res, tool_seen)
    print("selftest ok")


async def _amain(args) -> None:
    if not os.getenv("QWM_API_KEY", "").strip():
        raise SystemExit("qwm: QWM_API_KEY is not set; put it in ~/.config/qwm/.env or export it")
    in_path = Path(args.input)
    cands = _cap(json.loads(in_path.read_text(encoding="utf-8")))
    eff = _effort(args.effort)
    repo = Path(args.repo).resolve() if args.repo else None
    await run(cands, args.model, eff, Path(args.output), repo=repo)


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m qwm.triage", description=__doc__.splitlines()[0])
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--effort", default=EFFORT)
    ap.add_argument("--input", default=".qwm/candidates.json")
    ap.add_argument("--output", default=".qwm/triage.json")
    ap.add_argument("--repo", default=None, help="optional repository root for read-only lookups")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest()
        return
    asyncio.run(_amain(args))


if __name__ == "__main__":
    main()

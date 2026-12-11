"""Stage 2 triage: one isolated LLM call per slice candidate, strict-JSON verdict.

Reads .qwm/candidates.json, keeps only CANDIDATE verdicts in .qwm/triage.json.
Usage: python -m qwm.triage [--model M] [--effort E]
"""
import argparse, asyncio, json, re, tempfile, uuid
from pathlib import Path

import aiohttp

from . import turn
from .chat import EFFORT, MODEL

SYSTEM = """You are a security triage agent. You see one code slice and decide whether untrusted input reaches a dangerous sink, or an authz/IDOR gap exists.
Reply with strict JSON only: no markdown, no prose, no code fences.
- Safe, unreachable, sanitized, or authorization checked: {"verdict": "DROP", "reason": "<1 short factual line>"}
- Exploitable path is realistic: {"verdict": "CANDIDATE", "vuln_type": "<type>", "source": "<file:line>", "sink": "<file:line>", "taint_path": ["step 1", "step 2"], "exploit_strategy": "<how to reproduce in a PoC>"}
When in doubt, DROP. Never invent files, lines, or data flows not in the slice."""

REQUIRED = ("vuln_type", "source", "sink", "taint_path", "exploit_strategy")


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
    if v["verdict"] == "DROP" and not isinstance(v.get("reason"), str):
        return None
    if v["verdict"] == "CANDIDATE" and not all(k in v for k in REQUIRED):
        return None
    return v


async def _deny(_: str) -> bool:
    return False


async def _verdict(session, cand: dict, model: str, effort: str, turn_fn=turn) -> dict:
    """One fresh context per candidate; one retry on invalid JSON, then DROP/invalid_json."""
    payload = {
        "kind": cand["kind"],
        "rule": cand["rule"],
        "file_line": f"{cand['file']}:{cand['line']}",
        "callers": cand.get("callers", []),
        "code_slice": cand.get("code_slice", ""),
    }
    # shortcut: the model only sees the slice, no repo search
    # -> pass file paths so a later stage can fetch more context on demand
    user = json.dumps(payload, ensure_ascii=False)
    for _ in range(2):
        msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]
        stats = {"cost": 0.0, "ctx": 0, "effort": effort}
        await turn_fn(session, msgs, uuid.uuid4().hex, model, stats, _deny)
        text = next((m.get("content") for m in reversed(msgs) if m["role"] == "assistant"), "")
        if (v := parse_verdict(text or "")) is not None:
            return v
    return {"verdict": "DROP", "reason": "invalid_json"}


def _write(path: Path, kept: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(kept, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(path)


async def run(cands: list[dict], model: str, effort: str, in_path: Path, out_path: Path | None = None, session=None, turn_fn=turn) -> list[dict]:
    own = session is None
    if own:
        session_cm = aiohttp.ClientSession(trust_env=True)
        session = await session_cm.__aenter__()
    kept, failed = [], 0
    try:
        for cand in cands:
            # written before each candidate so a crash never leaves a stale file or loses finished verdicts
            if out_path is not None:
                _write(out_path, kept)
            try:
                v = await _verdict(session, cand, model, effort, turn_fn)
            except Exception as e:  # one failed call must not throw away the whole run
                failed += 1
                print(f"error {cand['id']}: {e}")
                continue
            if v["verdict"] == "CANDIDATE":
                kept.append({**cand, **v})
    finally:
        if own:
            await session_cm.__aexit__(None, None, None)
    if out_path is not None:
        _write(out_path, kept)
    print(f"total {len(cands)} / kept {len(kept)} / dropped {len(cands) - len(kept)} / errors {failed}")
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

    async def fake_turn(session, msgs, sid, model, stats, confirm_fn):
        calls.append((model, [m["role"] for m in msgs], bool(stats.get("sub"))))
        # simulate the assistant reply turn() would append
        msgs.append({"role": "assistant", "content": queue.pop(0)})

    cands = [
        {"id": "a", "kind": "sink", "rule": "open", "file": "app.py", "line": 3, "callers": [], "code_slice": "open(p)"},
        {"id": "b", "kind": "sink", "rule": "open", "file": "app.py", "line": 5, "callers": ["app.py:main"], "code_slice": "open(p)"},
        {"id": "c", "kind": "authz", "rule": "authz:user_id", "file": "app.py", "line": 9, "callers": [], "code_slice": "def f(user_id): ..."},
        {"id": "d", "kind": "sink", "rule": "eval", "file": "app.py", "line": 12, "callers": [], "code_slice": "eval(x)"},
    ]

    async def go():
        return await run(cands, "fake-model", "", Path("/tmp/x.json"), None, session=object(), turn_fn=fake_turn)

    kept = asyncio.run(go())
    assert [k["id"] for k in kept] == ["b"], kept
    assert kept[0]["vuln_type"] == "path_traversal" and kept[0]["taint_path"]
    assert len(calls) == 6, calls  # DROP, CANDIDATE, bad+retry, bad+retry(invalid_json DROP)
    assert all(roles == ["system", "user"] for _, roles, _ in calls), calls  # fully isolated contexts
    assert all(not sub for _, _, sub in calls)

    assert parse_verdict(good_drop)["verdict"] == "DROP"
    assert parse_verdict("```json\n" + good_cand + "\n```")["verdict"] == "CANDIDATE"
    assert parse_verdict("prose " + good_drop + " tail") is not None
    assert parse_verdict("no json") is None
    assert parse_verdict('{"verdict": "CANDIDATE"}') is None  # missing fields
    assert parse_verdict('{"verdict": "MAYBE"}') is None

    # one failed API call must not end the run, and the file must hold what was decided before it
    async def flaky_turn(session, msgs, sid, model, stats, confirm_fn):
        if '"file_line": "app.py:3"' in msgs[1]["content"]:
            raise RuntimeError("429 rate limit")
        msgs.append({"role": "assistant", "content": good_cand})

    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "triage.json"
        kept = asyncio.run(run(cands[:2], "fake-model", "", Path("/tmp/x.json"), out, session=object(), turn_fn=flaky_turn))
        saved = json.loads(out.read_text(encoding="utf-8"))
    assert [k["id"] for k in kept] == ["b"] and [k["id"] for k in saved] == ["b"], (kept, saved)
    print("selftest ok")


async def _amain(args) -> None:
    in_path = Path(args.input)
    cands = json.loads(in_path.read_text(encoding="utf-8"))
    eff = _effort(args.effort)
    await run(cands, args.model, eff, in_path, Path(args.output))


def _effort(v: str) -> str:
    v = (v or "").strip().lower()
    return "" if v in ("", "off", "default", "none") else v


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m qwm.triage", description=__doc__.splitlines()[0])
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--effort", default=EFFORT)
    ap.add_argument("--input", default=".qwm/candidates.json")
    ap.add_argument("--output", default=".qwm/triage.json")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest()
        return
    asyncio.run(_amain(args))


if __name__ == "__main__":
    main()

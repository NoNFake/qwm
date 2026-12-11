"""Stage 4 reports: one markdown file per verified finding.

Reads .qwm/verified.json, writes reports/<id>_<vuln_type>.md.
Usage: python -m qwm.report [--model M] [--effort E] [--repo .] [--out reports]
"""
import argparse, asyncio, json, os, re, secrets, shutil, subprocess, tempfile
from pathlib import Path

import aiohttp

from .chat import EFFORT, MODEL, Reply, stream

SEVERITIES = ("Critical", "High", "Medium", "Low")

SYSTEM = """You write the report for one verified vulnerability. Its proof of concept was executed and printed its canary, so the finding is real.
Reply with strict JSON only: no markdown, no prose, no code fences.
{"severity": "Critical|High|Medium|Low", "summary": "<2-3 short sentences: what an attacker can do, and where>", "patch": "<unified diff against the repository root that removes the vulnerability>"}
The patch must be a minimal unified diff with "--- a/<file>" and "+++ b/<file>" headers and @@ hunk headers. Change only the lines needed to fix the vulnerability."""


def _json(text: str) -> dict:
    """The report object in a reply; ValueError when there is none or a field is missing."""
    m = re.search(r"\{.*\}", text, re.S)
    v = json.loads(m.group(0)) if m else None
    if not isinstance(v, dict) or not all(isinstance(v.get(k), str) for k in ("severity", "summary", "patch")):
        raise ValueError("reply is not a report object")
    return v


def _slug(vuln_type: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", vuln_type).strip("_") or "finding"


def _applies(patch: str, repo: Path) -> bool | None:
    """Whether git can apply the patch to the repository; None when git is not installed."""
    if not shutil.which("git"):
        return None
    r = subprocess.run(
        ["git", "apply", "--check", "--recount", "-C1", "-"],
        # git rejects a patch without its final newline, and one with CRLF line ends
        input=patch.replace("\r\n", "\n").strip() + "\n", cwd=repo, capture_output=True, text=True,
    )
    return r.returncode == 0


def _markdown(cand: dict, r: dict, applies: bool | None) -> str:
    severity = r["severity"] if r["severity"] in SEVERITIES else "Unknown"
    status = {
        True: "applies cleanly (git apply --check)",
        False: "does not apply cleanly, review by hand",
        None: "not checked, git is not installed",
    }[applies]
    steps = "\n".join(f"{i}. {s}" for i, s in enumerate(cand["taint_path"], 1))
    return f"""# {cand['vuln_type']} in {cand['file']}:{cand['line']}

- ID: {cand['id']}
- Severity: {severity}
- Rule: {cand['rule']}
- Proof: executed, canary `{cand['canary']}` printed (tries: {cand['attempts']})

## Summary

{r['summary']}

## Flow

Source: {cand['source']} -> Sink: {cand['sink']}

{steps}

## Proof of concept

```python
{cand['poc']}
```

Output:

```
{cand['output'].strip()}
```

## Suggested patch

```diff
{r['patch'].strip()}
```

Patch status: {status}.
"""


async def _assess(session, cand: dict, model: str, effort: str, stream_fn=stream, stats=None) -> dict:
    payload = {
        k: cand.get(k)
        for k in ("vuln_type", "rule", "file", "line", "source", "sink", "taint_path", "exploit_strategy", "code_slice", "poc", "output")
    }
    reply = await stream_fn(
        session,
        [{"role": "system", "content": SYSTEM}, {"role": "user", "content": json.dumps(payload, ensure_ascii=False)}],
        sid=secrets.token_hex(16), model=model, effort=effort, emit=lambda *_: None,
    )
    if stats is not None:
        stats["cost"] += (reply.usage or {}).get("opencode", {}).get("allowance", 0)
    return _json(reply.text)


async def run(cands: list[dict], repo: Path, model: str, effort: str, out_dir: Path, session=None, stream_fn=stream) -> list[Path]:
    own = session is None
    if own:
        session_cm = aiohttp.ClientSession(trust_env=True)
        session = await session_cm.__aenter__()
    out_dir.mkdir(parents=True, exist_ok=True)
    written, failed, stats = [], 0, {"cost": 0.0}
    try:
        for cand in cands:
            try:
                r = await _assess(session, cand, model, effort, stream_fn, stats)
            except Exception as e:  # one bad reply must not throw away the whole run
                failed += 1
                print(f"error {cand['id']}: {e}")
                continue
            applies = _applies(r["patch"], repo)
            path = out_dir / f"{cand['id']}_{_slug(cand['vuln_type'])}.md"
            path.write_text(_markdown(cand, r, applies), encoding="utf-8")
            written.append(path)
            print(f"report {path} · {r['severity']} · patch {'applies' if applies else 'not verified'}")
    finally:
        if own:
            await session_cm.__aexit__(None, None, None)
    print(f"total {len(cands)} / written {len(written)} / errors {failed} · ${stats['cost']:.4f}")
    return written


def selftest() -> None:
    with tempfile.TemporaryDirectory() as d:
        repo = Path(d) / "repo"
        repo.mkdir()
        (repo / "app.py").write_text("def f(x):\n    return eval(x)\n", encoding="utf-8")
        good = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def f(x):\n-    return eval(x)\n+    return ast.literal_eval(x)\n"
        bad = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def g(y):\n-    return y\n+    return y\n"
        cand = {
            "id": "ab12cd34", "kind": "sink", "rule": "eval", "file": "app.py", "line": 2, "func_name": "f",
            "code_slice": "def f(x):\n    return eval(x)", "callers": [],
            "verdict": "CANDIDATE", "vuln_type": "Code Injection (eval)", "source": "app.py:1", "sink": "app.py:2",
            "taint_path": ["x comes from the caller", "eval(x)"], "exploit_strategy": "pass a quoted string",
            "poc": 'import app\nprint("CANARY=" + app.f(repr("qwm-1")))', "canary": "qwm-1", "attempts": 1,
            "output": "CANARY=qwm-1\n",
        }
        replies = [
            json.dumps({"severity": "Critical", "summary": "Arbitrary code runs.", "patch": good}),
            json.dumps({"severity": "High", "summary": "Bad patch.", "patch": bad}),
            "not json",
        ]

        async def fake_stream(session, messages, **kw):
            return Reply(replies.pop(0), [], {"opencode": {"allowance": 0.01}}, 0.0, 0.0)

        cands = [cand, {**cand, "id": "ff00ff00"}, {**cand, "id": "dead0000"}]
        written = asyncio.run(run(cands, repo, "fake-model", "", Path(d) / "reports", session=object(), stream_fn=fake_stream))
        assert [p.name for p in written] == ["ab12cd34_Code_Injection_eval.md", "ff00ff00_Code_Injection_eval.md"], written
        one = written[0].read_text(encoding="utf-8")
        assert "Severity: Critical" in one and "Arbitrary code runs." in one, one
        assert "1. x comes from the caller" in one and "2. eval(x)" in one, one
        assert 'print("CANARY=" + app.f' in one and "+    return ast.literal_eval(x)" in one, one
        if shutil.which("git"):
            assert "applies cleanly" in one, one
            assert "does not apply cleanly" in written[1].read_text(encoding="utf-8")
            # a model often omits the final newline; git calls that a corrupt patch
            assert _applies(good.rstrip("\n"), repo) and _applies(good.replace("\n", "\r\n"), repo)
        assert _json('prose {"severity": "Low", "summary": "s", "patch": "p"} tail')["severity"] == "Low"
        try:
            _json('{"severity": "Low"}')
        except ValueError:
            pass
        else:
            raise AssertionError("missing fields accepted")
    print("selftest ok")


async def _amain(args) -> None:
    if not os.getenv("QWM_API_KEY", "").strip():
        raise SystemExit("qwm: QWM_API_KEY is not set; put it in ~/.config/qwm/.env or export it")
    cands = json.loads(Path(args.input).read_text(encoding="utf-8"))
    await run(cands, Path(args.repo).resolve(), args.model, _effort(args.effort), Path(args.out))


def _effort(v: str) -> str:
    v = (v or "").strip().lower()
    return "" if v in ("", "off", "default", "none") else v


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m qwm.report", description=__doc__.splitlines()[0])
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--effort", default=EFFORT)
    ap.add_argument("--input", default=".qwm/verified.json")
    ap.add_argument("--out", default="reports")
    ap.add_argument("--repo", default=".", help="repository root the findings were found in")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest()
        return
    asyncio.run(_amain(args))


if __name__ == "__main__":
    main()

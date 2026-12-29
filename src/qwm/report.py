"""Stage 4 reports: one markdown file per verified finding, plus a SARIF file for the whole run.

Reads .qwm/verified.json, writes reports/<id>_<vuln_type>.md and reports/report.sarif.
With --verify-patch the suggested patch is applied to a copy of the repository and the PoC is
re-run there: a fixed finding must stop printing its canary.
Usage: python -m qwm.report [--model M] [--effort E] [--repo .] [--out reports] [--verify-patch] [--test-cmd CMD]
"""
import argparse, asyncio, json, math, os, re, secrets, shlex, shutil, subprocess, tempfile
from pathlib import Path

import aiohttp

from . import poc
from .chat import EFFORT, MODEL, Reply, _conc, _effort, _usage_cost, stream
from .pentest import scanner_brief
from .progress import Progress, quiet
from .triage import _cap, _valid_cand
from .tools import _SECRET_ENV

_GIT_ENV = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}

SEVERITIES = ("Critical", "High", "Medium", "Low")
LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}

SYSTEM = """You write the report for one verified vulnerability. Its proof of concept was executed and printed its canary, so the finding is real.
Use plain text only in reasoning (no Markdown, zero emojis anywhere).
Reply with strict JSON only: no markdown, no prose, no code fences, no emojis.
{"severity": "Critical|High|Medium|Low", "summary": "<2-3 short sentences: what an attacker can do, and where>", "patch": "<unified diff against the repository root that removes the vulnerability>", "cvss": {"AV": "N|A|L|P", "AC": "L|H", "PR": "N|L|H", "UI": "N|R", "S": "U|C", "C": "H|L|N", "I": "H|L|N", "A": "H|L|N"}}
The patch must be a minimal unified diff with "--- a/<file>" and "+++ b/<file>" headers and @@ hunk headers. Change only the lines needed to fix the vulnerability.
The cvss object holds CVSS 3.1 base metrics for this finding."""


def _json(text: str) -> dict:
    """The report object in a reply; ValueError when there is none or a field is missing."""
    m = re.search(r"\{.*\}", text, re.S)
    v = json.loads(m.group(0)) if m else None
    if not isinstance(v, dict) or not all(isinstance(v.get(k), str) for k in ("severity", "summary", "patch")):
        raise ValueError("reply is not a report object")
    return v


def _slug(vuln_type: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", vuln_type).strip("._") or "finding"


CVSS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def _cvss(v) -> tuple[str, float] | None:
    """CVSS 3.1 base vector and score from the model's metric choices; None when they are invalid."""
    m = {k: str((v or {}).get(k, "")).upper() for k in METRICS}
    try:
        av, ac, ui = CVSS["AV"][m["AV"]], CVSS["AC"][m["AC"]], CVSS["UI"][m["UI"]]
        pr, c, i, a = PR[m["S"]][m["PR"]], CVSS["C"][m["C"]], CVSS["I"][m["I"]], CVSS["A"][m["A"]]
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    expl = 8.22 * av * ac * pr * ui
    if iss == 0:
        score = 0.0
    elif m["S"] == "U":
        score = min(6.42 * iss + expl, 10.0)
    else:
        score = min(1.08 * (7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 + expl), 10.0)
    score = math.ceil(score * 10) / 10  # the spec rounds up, not to nearest
    return "CVSS:3.1/" + "/".join(f"{k}:{m[k]}" for k in METRICS), score


def _applies(patch: str, repo: Path) -> bool | None:
    """Whether git can apply the patch to the repository; None when git is not installed."""
    if not shutil.which("git"):
        return None
    try:
        r = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "apply", "--check", "--recount", "-C1", "-"],
            # git rejects a patch without its final newline, and one with CRLF line ends
            input=patch.replace("\r\n", "\n").strip() + "\n",
            cwd=repo, capture_output=True, text=True,
            env={**os.environ, **_GIT_ENV}, timeout=30,
        )
        return r.returncode == 0
    except subprocess.TimeoutExpired:
        return False


def _patched(repo: Path, patch: str, d: Path) -> Path | None:
    """A copy of the repository with the patch applied, or None when git is missing or the patch fails."""
    if not shutil.which("git"):
        return None
    dst = d / "repo"
    # shortcut: heavy build dirs are skipped by name -> use the target's .gitignore
    shutil.copytree(repo, dst, symlinks=True, ignore=shutil.ignore_patterns(
        ".git", ".venv", "venv", "node_modules", "__pycache__", ".qwm", "reports"))
    if (nm := repo / "node_modules").is_dir() and not (dst / "node_modules").exists():
        (dst / "node_modules").symlink_to(nm)
    try:
        r = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "apply", "--recount", "-C1", "-"],
            input=patch.replace("\r\n", "\n").strip() + "\n",
            cwd=dst, capture_output=True, text=True,
            env={**os.environ, **_GIT_ENV}, timeout=30,
        )
        return dst if r.returncode == 0 else None
    except subprocess.TimeoutExpired:
        return None


def _tests(
    cmd: str,
    cwd: Path,
    repo: Path | None = None,
    python: str | None = None,
    *,
    unattended: bool = False,
) -> int:
    """Exit code of the user's test command in the patched copy; 124 timeout, 127 not runnable."""
    env = {k: v for k, v in os.environ.items() if k not in _SECRET_ENV}
    try:
        argv = shlex.split(cmd)
        if not argv:
            return 127
        extra = (shutil.which(argv[0]),)
        if sandbox := poc._sandbox(cwd, repo or cwd, python=python, unattended=unattended, extra_bins=extra):
            env["HOME"] = env["TMPDIR"] = str(cwd)
            argv = [*sandbox, *argv]
        return subprocess.run(
            argv, cwd=cwd, capture_output=True, text=True, env=env,
            timeout=int(os.getenv("QWM_TEST_TIMEOUT", "300")),
        ).returncode
    except subprocess.TimeoutExpired:
        return 124
    except (OSError, ValueError, RuntimeError):
        return 127


_BROKEN_RX = re.compile(r"\b(?:SyntaxError|IndentationError|TabError|ModuleNotFoundError|Cannot find module)\b")


async def _verify_patch(
    cand: dict,
    patch: str,
    repo: Path,
    python: str | None,
    test_cmd: str | None,
    approve=None,
) -> dict:
    """Apply the patch to a copy and re-run the PoC there: closed means the canary is gone."""
    check: dict[str, object] = {"closed": None, "exit": None, "tests": None}
    if approve is not None and not await approve(cand["id"], cand["poc"]):
        check["closed"] = "declined"
        return check
    unattended = approve is None
    with tempfile.TemporaryDirectory() as d:
        if (dst := await asyncio.to_thread(_patched, repo, patch, Path(d))) is None:
            return check
        out, code = await poc._run(cand["poc"], dst, python, cand.get("lang", "python"), unattended=unattended)
        check["exit"] = code
        if f"CANARY={cand['canary']}" in out:
            check["closed"] = False
        elif code != 0 and _BROKEN_RX.search(out):
            check["closed"] = "broken"
        else:
            check["closed"] = True
        if test_cmd:
            # the test command can run for minutes: keep the event loop free for the other reports
            check["tests"] = await asyncio.to_thread(_tests, test_cmd, dst, repo, python, unattended=unattended)
    return check


def _sarif(entries: list[dict], path: Path) -> None:
    """SARIF 2.1.0 for the run; entries carry severity, summary, file, line, rule and CVSS."""
    results = [{
        "ruleId": e["rule"],
        "level": LEVEL.get(e["severity"], "note"),
        "message": {"text": e["summary"]},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": e["file"]},
            "region": {"startLine": e["line"]},
        }}],
        "properties": {"severity": e["severity"], "cvss": e.get("cvss", "")},
    } for e in entries]
    path.write_text(json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "qwm", "informationUri": "https://github.com/NoNFake/qwm"}},
                  "results": results}],
    }, ensure_ascii=False, indent=1), encoding="utf-8")


def _markdown(cand: dict, r: dict, applies: bool | None, cvss: tuple[str, float] | None, check: dict | None) -> str:
    severity = r["severity"] if r["severity"] in SEVERITIES else "Unknown"
    status = {
        True: "applies cleanly (git apply --check)",
        False: "does not apply cleanly, review by hand",
        None: "not checked, git is not installed",
    }[applies]
    score = f"- {cvss[0]} ({cvss[1]:.1f})" if cvss else "- CVSS: not scored"
    steps = "\n".join(f"{i}. {s}" for i, s in enumerate(cand["taint_path"], 1))
    verify = ""
    if check is not None:
        ex = "" if check.get("exit") is None else f" (exit {check['exit']})"
        closed = {
            True: f"canary no longer printed{ex} (a broken build also passes this)",
            False: f"canary still printed{ex}",
            "broken": f"inconclusive: patched target failed to load/parse{ex}",
            "declined": "skipped (declined by user)",
            None: "not run, the patch did not apply",
        }[check["closed"]]
        tests = "not run" if check["tests"] is None else f"exit {check['tests']}"
        verify = f"""
## Patch verification

- PoC on the patched copy: {closed}
- Tests: {tests}
"""
    sink_note = f" (sink confirmed: {cand['sink_hit']})" if cand.get("sink_hit") else ""
    proof_note = (
        f"PoC executed; canary `{cand['canary']}` printed (tries: {cand['attempts']}){sink_note}."
        if sink_note
        else f"PoC executed; canary `{cand['canary']}` printed (tries: {cand['attempts']}). The gate checks the canary string, not that the sink produced it."
    )
    return f"""# {cand['vuln_type']} in {cand['file']}:{cand['line']}

- ID: {cand['id']}
- Severity: {severity}
- Rule: {cand['rule']}
{score}
- Proof: {proof_note}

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
{verify}"""


async def _assess(session, cand: dict, model: str, effort: str, stream_fn=stream, stats=None) -> dict:
    payload = {
        k: cand.get(k)
        for k in ("vuln_type", "rule", "file", "line", "source", "sink", "taint_path", "exploit_strategy", "code_slice", "poc", "output")
    }
    system = scanner_brief(
        "assess severity, write the finding report and a minimal fix patch for a verified vulnerability"
    ) + "\n\n" + SYSTEM
    reply = await stream_fn(
        session,
        [{"role": "system", "content": system}, {"role": "user", "content": json.dumps(payload, ensure_ascii=False)}],
        sid=secrets.token_hex(16), model=model, effort=effort, temp=0.0, emit=lambda *_: None,
    )
    if stats is not None:
        stats["cost"] += _usage_cost(reply.usage, reply.model)[0]
    return _json(reply.text)


async def run(cands: list[dict], repo: Path, model: str, effort: str, out_dir: Path,
              verify: bool = False, test_cmd: str | None = None, python: str | None = None,
              session=None, stream_fn=stream, approve=None) -> list[Path]:
    own = session is None
    if own:
        session_cm = aiohttp.ClientSession(trust_env=True)
        session = await session_cm.__aenter__()
    out_dir.mkdir(parents=True, exist_ok=True)
    dedup: list[dict] = []
    seen_keys: set[tuple[object, ...]] = set()
    for c in cands:
        if not isinstance(c, dict):
            dedup.append(c)
            continue
        key = (c.get("file"), c.get("line"), c.get("rule"))
        if key not in seen_keys:
            seen_keys.add(key)
            dedup.append(c)
    cands = dedup
    failed, stats = 0, {"cost": 0.0}
    results: list[tuple[Path, dict] | None] = [None] * len(cands)
    progress = Progress("report", len(cands))
    sem = asyncio.Semaphore(_conc())
    lock = asyncio.Lock()
    approve_fn = None
    if approve is not None:
        async def approve_fn(cand_id, script):
            async with lock:
                progress.close()
                quiet(True)
                try:
                    return await approve(cand_id, script)
                finally:
                    quiet(False)

    async def one(i: int, cand: dict) -> None:
        nonlocal failed
        async with sem:
            progress.start()
            try:
                if not _valid_cand(cand):
                    failed += 1
                    progress.line(f"error {cand.get('id', '?') if isinstance(cand, dict) else '?'}: malformed candidate")
                    return
                try:
                    r = await _assess(session, cand, model, effort, stream_fn, stats)
                    applies = await asyncio.to_thread(_applies, r["patch"], repo)
                    cvss = _cvss(r.get("cvss"))
                    check = None
                    if verify and applies and cand.get("poc") and cand.get("canary"):
                        try:
                            check = await _verify_patch(cand, r["patch"], repo, python, test_cmd, approve=approve_fn)
                        except Exception as e:  # a failed copy or PoC run must not end the report run
                            progress.line(f"verify error {cand['id']}: {e}")
                    path = out_dir / f"{_slug(cand['id'])}_{_slug(cand['vuln_type'])}.md"
                    if not path.resolve().is_relative_to(out_dir.resolve()):
                        raise ValueError(f"report path escapes output directory: {path}")
                    path.write_text(_markdown(cand, r, applies, cvss, check), encoding="utf-8")
                    results[i] = (path, {"rule": cand["rule"], "severity": r["severity"], "summary": r["summary"],
                                         "file": cand["file"], "line": cand["line"], "cvss": cvss[0] if cvss else ""})
                    closed = (
                        "" if check is None
                        else " · closed" if check["closed"] is True
                        else " · broken" if check["closed"] == "broken"
                        else " · verify skipped" if check["closed"] == "declined"
                        else " · still open"
                    )
                    progress.line(f"report {path} · {r['severity']} · patch {'applies' if applies else 'not verified'}{closed}")
                except Exception as e:  # one bad reply must not throw away the whole run
                    failed += 1
                    progress.line(f"error {cand.get('id', '?')}: {e}")
            finally:
                progress.finish()

    try:
        await asyncio.gather(*(one(i, c) for i, c in enumerate(cands)))
    finally:
        progress.close()
        if own:
            await session_cm.__aexit__(None, None, None)
    written = [r[0] for r in results if r]
    entries = [r[1] for r in results if r]
    _sarif(entries, out_dir / "report.sarif")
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
        fixed = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def f(x):\n-    return eval(x)\n+    raise ValueError(\"eval disabled\")\n"
        still = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,3 @@\n def f(x):\n+    # keep eval for the test\n     return eval(x)\n"
        cvss = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}
        replies = [
            json.dumps({"severity": "Critical", "summary": "Arbitrary code runs.", "patch": still, "cvss": cvss}),
            json.dumps({"severity": "High", "summary": "Bad patch.", "patch": bad}),
            json.dumps({"severity": "High", "summary": "Fixes it.", "patch": fixed}),
            "not json",
        ]

        async def fake_stream(session, messages, **kw):
            return Reply(replies.pop(0), [], {"opencode": {"allowance": 0.01}}, 0.0, 0.0)

        cands = [
            cand,
            {**cand, "id": "ff00ff00", "rule": "exec"},
            {**cand, "id": "cc00cc00", "rule": "os.system"},
            {**cand, "id": "dead0000", "rule": "open"},
        ]
        os.environ["QWM_CONCURRENCY"] = "1"  # the reply queue below is order-sensitive
        try:
            written = asyncio.run(run(cands, repo, "fake-model", "", Path(d) / "reports", verify=True,
                                      session=object(), stream_fn=fake_stream))
        finally:
            os.environ.pop("QWM_CONCURRENCY", None)
        assert [p.name for p in written] == [
            "ab12cd34_Code_Injection_eval.md", "ff00ff00_Code_Injection_eval.md", "cc00cc00_Code_Injection_eval.md",
        ], written
        one = written[0].read_text(encoding="utf-8")
        assert "Severity: Critical" in one and "Arbitrary code runs." in one, one
        assert "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.8)" in one, one
        assert "1. x comes from the caller" in one and "2. eval(x)" in one, one
        assert 'print("CANARY=" + app.f' in one and "+    # keep eval for the test" in one, one
        if shutil.which("git"):
            assert "applies cleanly" in one, one
            assert "does not apply cleanly" in written[1].read_text(encoding="utf-8")
            # the first patch leaves the exploit working, the third closes it
            assert "canary still printed" in one, one
            assert "canary no longer printed" in written[2].read_text(encoding="utf-8")
            # a model often omits the final newline; git calls that a corrupt patch
            assert _applies(good.rstrip("\n"), repo) and _applies(good.replace("\n", "\r\n"), repo)
            # a patch that breaks syntax/imports must report inconclusive, not closed
            broken_patch = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def f(x):\n-    return eval(x)\n+    return (\n"
            chk = asyncio.run(_verify_patch(cand, broken_patch, repo, None, None))
            assert chk["closed"] == "broken" and chk["exit"] != 0, chk
            md = _markdown(cand, {"severity": "High", "summary": "s", "patch": broken_patch}, True, None, chk)
            assert "inconclusive" in md, md
        sarif = json.loads((Path(d) / "reports" / "report.sarif").read_text(encoding="utf-8"))
        assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == 3, sarif
        res = sarif["runs"][0]["results"][0]
        assert res["level"] == "error" and res["locations"][0]["physicalLocation"]["region"]["startLine"] == 2, res
        assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app.py", res
        assert _json('prose {"severity": "Low", "summary": "s", "patch": "p"} tail')["severity"] == "Low"
        try:
            _json('{"severity": "Low"}')
        except ValueError:
            pass
        else:
            raise AssertionError("missing fields accepted")

        # reports run concurrently: QWM_CONCURRENCY bounds the calls, the output keeps input order
        peak = live = 0

        async def slow_stream(session, messages, **kw):
            nonlocal peak, live
            live += 1
            peak = max(peak, live)
            await asyncio.sleep(0.05)
            live -= 1
            line = json.loads(messages[1]["content"])["line"]
            return Reply(json.dumps({"severity": "High", "summary": f"finding {line}", "patch": fixed, "cvss": cvss}),
                         [], None, 0.0, 0.0)

        three = [{**cand, "id": f"p{i}", "line": i} for i in (3, 5, 7)]
        os.environ["QWM_CONCURRENCY"] = "2"
        try:
            written = asyncio.run(run(three, repo, "fake-model", "", Path(d) / "parallel", session=object(),
                                      stream_fn=slow_stream))
        finally:
            os.environ.pop("QWM_CONCURRENCY", None)
        assert peak == 2 and [p.name.split("_")[0] for p in written] == ["p3", "p5", "p7"], (peak, written)

        # duplicate (file, line, rule) entries collapse to one report; sink_hit is rendered
        dup_cand = {**cand, "id": "d1", "sink_hit": "eval"}
        dup_out = Path(d) / "dedup"
        written = asyncio.run(run([dup_cand, {**dup_cand, "id": "d2"}], repo, "fake-model", "", dup_out,
                                  session=object(), stream_fn=slow_stream))
        assert len(written) == 1 and "sink confirmed: eval" in written[0].read_text(encoding="utf-8")
    print("selftest ok")


async def _amain(args) -> None:
    if not os.getenv("QWM_API_KEY", "").strip():
        raise SystemExit("qwm: QWM_API_KEY is not set; put it in ~/.config/qwm/.env or export it")
    cands = _cap(json.loads(Path(args.input).read_text(encoding="utf-8")))
    await run(cands, Path(args.repo).resolve(), args.model, _effort(args.effort), Path(args.out),
              verify=args.verify_patch, test_cmd=args.test_cmd, python=args.python,
              approve=None if args.yes else poc._approve)


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m qwm.report", description=__doc__.splitlines()[0])
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--effort", default=EFFORT)
    ap.add_argument("--input", default=".qwm/verified.json")
    ap.add_argument("--out", default="reports")
    ap.add_argument("--repo", default=".", help="repository root the findings were found in")
    ap.add_argument("--verify-patch", action="store_true",
                    help="apply each patch to a copy of the repository and re-run its PoC there")
    ap.add_argument("--test-cmd", default=None, help="test command to run in the patched copy, e.g. 'pytest -q'")
    ap.add_argument("--python", default=None, help="interpreter with the target's dependencies for the patched-copy run")
    ap.add_argument("--yes", action="store_true", help="skip confirmation before running PoCs/tests during --verify-patch")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest()
        return
    asyncio.run(_amain(args))


if __name__ == "__main__":
    main()

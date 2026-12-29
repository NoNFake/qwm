"""Stage 3 PoC gate: run a model-written proof of concept in a temp dir, keep only what prints the canary.

Reads .qwm/triage.json, writes .qwm/verified.json.
Each script is shown and confirmed before it runs; --yes skips the confirmation.
The run is sandboxed with bwrap (no network, repository read-only) when available; QWM_SANDBOX=off disables it.
Usage: python -m qwm.poc [--model M] [--effort E] [--repo .] [--python VENV_PYTHON] [--yes]
"""
import argparse, asyncio, contextlib, io, json, os, re, secrets, shutil, sys, tempfile
from pathlib import Path

import aiohttp

from . import confirm
from .chat import EFFORT, MODEL, Reply, _conc, _effort, _usage_cost, stream
from .pentest import scanner_brief
from .log import get_logger
from .tools import MAX_OUT, _kill_group, _num_env, sanitize_terminal

_log = get_logger("qwm.poc")
from .progress import Progress, quiet
from .triage import _cap, _valid_cand, _write

MAX_TRIES = 3
TIMEOUT = _num_env("QWM_POC_TIMEOUT", 60)  # seconds per run, None = no limit
_POC_ENV = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TERM", "SSL_CERT_FILE", "SSL_CERT_DIR")
_warned = False

SYSTEM = """You write one proof-of-concept script for a vulnerability that triage kept as a candidate.
The script runs alone in an empty temp directory; the repository root is on sys.path.
Prove the vulnerability by making the vulnerable code produce a canary value that only you know.
Rules:
- One self-contained Python script. No network. Do not start servers or daemons. Do not write outside the current directory. Do not modify the repository.
- Build the verification input yourself and pass it through the vulnerable code: import the target and call the function, or load the target file by path. Call Flask/FastAPI route handlers directly as Python functions (e.g. stubbing flask.request via setattr / types.SimpleNamespace on the imported module) instead of starting an HTTP server.
- Missing third-party packages import as MagicMock. A mocked decorator called with one function returns that function; everything else is a plain mock.
- The canary must come out of the sink: command output, evaluated value, file content, or the argument the sink received. Printing it without going through the sink is not a proof.
- On success print exactly one final line: CANARY=<canary>. On failure exit with a non-zero status.
- If previous_attempt is present in the JSON input, inspect failure_kind, repair_hint, and stderr to fix missing stubs/mocks, imports, or schema fields (422) before retrying.
- Keep reasoning brief in plain text (no Markdown, no emojis) and reply with the script only. No markdown, no explanation, no emojis."""

JS_SYSTEM = """You write one proof-of-concept script for a JavaScript vulnerability that triage kept as a candidate.
The script runs alone with node in an empty temp directory; the repository absolute path is in "repo".
Prove the vulnerability by making the vulnerable code produce the canary value from the request.
Rules:
- One self-contained CommonJS script. No network. Do not start servers or daemons. Do not write outside the current directory. Do not modify the repository.
- Require the target by absolute path, e.g. require("<repo>/src/file.js"). Build the verification input yourself and pass it through the vulnerable code; stub framework objects if needed.
- The canary must come out of the sink. Printing it without going through the sink is not a proof.
- On success print exactly one final line: CANARY=<canary>. On failure exit with a non-zero status.
- If previous_attempt is present in the JSON input, inspect failure_kind, repair_hint, and stderr to fix missing stubs/mocks, imports, or schema fields (422) before retrying.
- Keep reasoning brief in plain text (no Markdown, no emojis) and reply with the script only. No markdown, no explanation, no emojis."""

# shortcut: missing packages become mocks and a mocked decorator keeps the function, which covers
# the common "handler behind a framework decorator" case -> install real dependencies with --python
RUNNER = '''\
import atexit, builtins, functools, importlib.abc, importlib.util, marshal, os, pathlib, pickle, runpy, subprocess, sys, tarfile, urllib.request, xml.etree.ElementTree as _ET, zipfile
from unittest.mock import MagicMock

repo, script = sys.argv[1], sys.argv[2]
canary = sys.argv[3] if len(sys.argv) > 3 else ""
sys.argv = [script]
sys.path.insert(0, repo)
_HIT = ""
_IN_HOOK = False


def _val_has_canary(v):
    if isinstance(v, bytes):
        return canary in v.decode(errors="replace")
    if isinstance(v, str):
        return canary in v
    return canary in repr(v)


def _check_val(name, val):
    global _HIT, _IN_HOOK
    if _HIT or _IN_HOOK or not canary:
        return
    _IN_HOOK = True
    try:
        if _val_has_canary(val):
            _HIT = name
    except Exception:
        pass
    finally:
        _IN_HOOK = False


def _hit(name, args, kwargs):
    global _HIT, _IN_HOOK
    if _HIT or _IN_HOOK or not canary:
        return
    _IN_HOOK = True
    try:
        for v in (*args, *kwargs.values()):
            if _val_has_canary(v):
                _HIT = name
                return
    except Exception:
        pass
    finally:
        _IN_HOOK = False


class _FileProxy:
    def __init__(self, inner, label):
        self._inner = inner
        self._label = label

    def __getattr__(self, name):
        attr = getattr(self._inner, name)
        if name in ("read", "readline", "readlines"):
            def _r(*a, **k):
                res = attr(*a, **k)
                _check_val(self._label, res)
                return res
            return _r
        if name in ("write", "writelines"):
            def _w(*a, **k):
                _hit(self._label, a, k)
                return attr(*a, **k)
            return _w
        return attr

    def __iter__(self):
        for line in self._inner:
            _check_val(self._label, line)
            yield line

    def __enter__(self):
        self._inner.__enter__()
        return self

    def __exit__(self, *a):
        return self._inner.__exit__(*a)


def _wrap(obj, attr, label, pred=None, check_ret=False, wrap_file=False):
    orig = getattr(obj, attr, None)
    if orig is None:
        return

    @functools.wraps(orig)
    def wrapped(*a, **k):
        if pred is None or pred(a, k):
            _hit(label, a, k)
        res = orig(*a, **k)
        if check_ret:
            _check_val(label, res)
        if wrap_file and res is not None:
            return _FileProxy(res, label)
        return res

    if isinstance(obj, type(sys)) and hasattr(obj, "__name__"):
        wrapped.__module__ = obj.__name__
    setattr(obj, attr, wrapped)


if canary:
    _wrap(builtins, "eval", "eval", lambda a, _: bool(a) and isinstance(a[0], (str, bytes)))
    _wrap(builtins, "exec", "exec", lambda a, _: bool(a) and isinstance(a[0], (str, bytes)))
    _wrap(builtins, "open", "open", wrap_file=True)
    _wrap(os, "system", "os.system")
    _wrap(os, "popen", "os.popen")
    _wrap(subprocess, "Popen", "subprocess")
    _wrap(pickle, "loads", "pickle.loads")
    _wrap(marshal, "loads", "marshal.loads")
    _wrap(tarfile.TarFile, "extractall", "tarfile.extractall")
    _wrap(zipfile.ZipFile, "extractall", "zipfile.extractall")
    _wrap(_ET, "fromstring", "xml.etree.ElementTree.fromstring")
    _wrap(urllib.request, "urlopen", "urllib.request.urlopen", wrap_file=True)
    for _m in ("read_text", "write_text", "read_bytes", "write_bytes", "open"):
        _wrap(
            pathlib.Path,
            _m,
            f"Path.{_m}",
            check_ret=_m in ("read_text", "read_bytes"),
            wrap_file=_m == "open",
        )
    try:
        import yaml as _yaml
        _wrap(_yaml, "load", "yaml.load")
    except Exception:
        pass

    @atexit.register
    def _report_hit():
        if _HIT:
            print(f"QWM_SINK_HIT={_HIT}", flush=True)


class _Mock(MagicMock):
    def __call__(self, *a, **k):
        if len(a) == 1 and not k and callable(a[0]):
            return a[0]
        _hit(self._extract_mock_name() or "mock", a, k)
        return super().__call__(*a, **k)


class _Loader(importlib.abc.Loader):
    def create_module(self, spec):
        m = _Mock(name=spec.name)
        m.__name__, m.__path__, m.__spec__, m.__loader__ = spec.name, [], spec, self
        return m

    def exec_module(self, module):
        pass


class _Finder(importlib.abc.MetaPathFinder):
    """Anything that is not installed and not in the standard library imports as a mock."""

    def find_spec(self, fullname, path=None, target=None):
        if fullname.split(".")[0] in sys.stdlib_module_names:
            return None
        for finder in sys.meta_path:
            if finder is not self:
                try:
                    if finder.find_spec(fullname, path, target):
                        return None
                except Exception:
                    pass
        return importlib.util.spec_from_loader(fullname, _Loader())


sys.meta_path.append(_Finder())
runpy.run_path(script, run_name="__main__")
'''


def _script(text: str) -> str:
    """The script in the reply: inside a code fence when there is one, the whole text otherwise."""
    cleaned = re.sub(r"<[|｜]DSML[|｜]\s*(?:tool_)?calls\b.*?(?:</[|｜]DSML[|｜]\s*(?:tool_)?calls\s*>|$)", "", text, flags=re.S)
    cleaned = re.sub(r"</?[|｜]DSML[|｜][^>]*>", "", cleaned)
    m = re.search(r"```(?:python|javascript|js)?\n(.*?)```", cleaned, re.S)
    out = (m.group(1) if m else cleaned).strip()
    out = re.sub(r"<[|｜]DSML[|｜]\s*(?:tool_)?calls\b.*?(?:</[|｜]DSML[|｜]\s*(?:tool_)?calls\s*>|$)", "", out, flags=re.S)
    return re.sub(r"</?[|｜]DSML[|｜][^>]*>", "", out).strip()


def _sandbox(
    d: Path,
    repo: Path,
    python: str | None = None,
    *,
    unattended: bool = False,
    extra_bins: tuple[str | None, ...] = (),
) -> list[str] | None:
    """Wrapper that cuts the network, hides $HOME and /tmp, and mounts the repository read-only.

    QWM_SANDBOX=auto|bwrap|unshare|require|off; require fails closed when no sandbox tool exists.
    """
    global _warned
    mode = os.getenv("QWM_SANDBOX", "auto").strip().lower()
    if mode in ("off", "0", "no", "false"):
        return None
    required = mode in ("require", "strict")
    if mode in ("auto", "bwrap", "require", "strict") and (bwrap := shutil.which("bwrap")):
        home = Path.home().resolve()
        tmp_root = Path("/tmp").resolve()
        hidden = {home, Path("/tmp"), tmp_root}
        shared_roots = {home, home.resolve(), home / ".local", (home / ".local").resolve(), Path("/")}
        repo_res = repo.resolve()
        d_res = d.resolve()
        args = [bwrap, "--unshare-net", "--unshare-pid", "--die-with-parent",
                "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
                "--tmpfs", "/tmp", "--tmpfs", str(home)]
        ro_binds: list[tuple[Path, Path]] = [(repo_res, repo_res)]
        for p in (Path(sys.prefix), Path(sys.base_prefix)):
            if p.resolve() not in shared_roots:
                ro_binds.append((p.resolve(), p))
                ro_binds.append((p.resolve(), p.resolve()))
        for raw in (python, sys.executable, shutil.which("node"), *extra_bins):
            if not raw:
                continue
            cur = Path(raw)
            for _ in range(8):
                cand_root = cur.parent.parent if cur.parent.name == "bin" else cur.parent
                if cand_root.resolve() in shared_roots:
                    # Do not expose all of $HOME or ~/.local; bind only the binary and its lib/ dir.
                    ro_binds.append((cur.resolve(), cur))
                    ro_binds.append((cur.resolve(), cur.resolve()))
                    if (lib_dir := cand_root / "lib").is_dir():
                        ro_binds.append((lib_dir.resolve(), lib_dir))
                        ro_binds.append((lib_dir.resolve(), lib_dir.resolve()))
                else:
                    ro_binds.append((cand_root.resolve(), cand_root))
                    ro_binds.append((cand_root.resolve(), cand_root.resolve()))
                if not cur.is_symlink():
                    break
                nxt = cur.readlink()
                cur = Path(os.path.normpath(nxt if nxt.is_absolute() else cur.parent / nxt))
        seen: list[Path] = []
        for src, dst in sorted({(s, d_p) for s, d_p in ro_binds if s.exists()}, key=lambda pair: len(pair[1].parts)):
            if any(dst.is_relative_to(h) and dst != h for h in hidden) and not any(dst.is_relative_to(s) for s in seen):
                seen.append(dst)
                args += ["--ro-bind", str(src), str(dst)]
        args += ["--bind", str(d), str(d), "--chdir", str(d)]
        env_files = [
            Path(os.getenv("QWM_CONFIG") or home / ".config" / "qwm" / ".env"),
            repo_res / ".env",
        ]
        if d_res != repo_res:
            env_files.append(d_res / ".env")
        for env_file in env_files:
            if not env_file.is_file():
                continue
            ef_res = env_file.resolve()
            if not any(ef_res.is_relative_to(h) for h in hidden) or any(
                ef_res.is_relative_to(s) for s in (*seen, d_res)
            ):
                args += ["--ro-bind", "/dev/null", str(ef_res)]
            if env_file != ef_res and env_file.parent.exists() and (
                not any(env_file.is_relative_to(h) for h in hidden)
                or any(env_file.is_relative_to(s) for s in (*seen, d_res))
            ):
                args += ["--ro-bind", "/dev/null", str(env_file)]
        return [*args, "--"]
    # shortcut: unshare isolates only the network, the filesystem stays the user's -> bwrap for both
    if mode in ("auto", "unshare", "require", "strict") and (unshare := shutil.which("unshare")):
        if mode == "auto" and unattended:
            raise RuntimeError(
                "bwrap is not installed; refusing unattended run without filesystem sandbox "
                "(install bwrap or set QWM_SANDBOX=unshare|off)"
            )
        if mode == "auto" and not _warned:
            _log.warning("bwrap not found; falling back to unshare (network isolated, filesystem NOT isolated)")
            print("qwm: bwrap not found; falling back to unshare (network isolated, filesystem NOT isolated)")
            _warned = True
        return [unshare, "-Urn", "--"]
    if required or (mode == "auto" and unattended):
        raise RuntimeError(f"QWM_SANDBOX={mode} but neither bwrap nor unshare is installed")
    if mode in ("auto", "bwrap", "unshare"):
        if not _warned:
            _log.warning("no sandbox tool found (QWM_SANDBOX=%s); PoC runs with user rights", mode)
            print(f"qwm: no sandbox tool found (QWM_SANDBOX={mode}); the PoC runs with your file and network rights")
            _warned = True
    return None


async def _run_detailed(
    script: str,
    repo: Path,
    python: str | None,
    lang: str = "python",
    canary: str = "",
    *,
    unattended: bool = False,
) -> tuple[str, str, int]:
    """Run the script in an empty temp dir; return (stdout, stderr, exit code)."""
    env = {k: os.environ[k] for k in _POC_ENV if k in os.environ}
    env["PYTHONPATH"] = env["NODE_PATH"] = str(repo)
    env["PYTHONDONTWRITEBYTECODE"] = "1"  # the repository must stay untouched
    with tempfile.TemporaryDirectory() as d:
        if lang == "javascript":
            (Path(d) / "poc.js").write_text(script, encoding="utf-8")
            cmd = ["node", "poc.js"]
        else:
            (Path(d) / "poc.py").write_text(script, encoding="utf-8")
            if python:
                cmd = [python, "poc.py"]
            else:
                (Path(d) / "runner.py").write_text(RUNNER, encoding="utf-8")
                cmd = [sys.executable, "runner.py", str(repo), "poc.py", *([canary] if canary else [])]
        if sandbox := _sandbox(Path(d), repo, python=python, unattended=unattended):
            env["HOME"] = env["TMPDIR"] = d  # nothing may write to the real home or /tmp
            cmd = [*sandbox, *cmd]
        else:
            for k in ("HOME", "TMPDIR"):
                if k in os.environ:
                    env[k] = os.environ[k]
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=d,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
            env=env,
        )

        async def _drain(pipe) -> bytes:
            chunks, total = [], 0
            while pipe is not None and total < MAX_OUT and (chunk := await pipe.read(4096)):
                chunks.append(chunk)
                total += len(chunk)
            return b"".join(chunks)

        try:
            out_b, err_b = await asyncio.wait_for(asyncio.gather(_drain(proc.stdout), _drain(proc.stderr)), timeout=TIMEOUT)
            await asyncio.wait_for(proc.wait(), timeout=5)
            code = proc.returncode
        except asyncio.TimeoutError:
            _kill_group(proc)
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(proc.wait(), timeout=2)
            out_b, err_b, code = b"", f"timeout after {TIMEOUT:g}s".encode(), 1
    return out_b.decode(errors="replace"), err_b.decode(errors="replace"), code


async def _run(
    script: str,
    repo: Path,
    python: str | None,
    lang: str = "python",
    canary: str = "",
    *,
    unattended: bool = False,
) -> tuple[str, int]:
    """Run the script in an empty temp dir; return (combined output, exit code)."""
    out, err, code = await _run_detailed(script, repo, python, lang, canary=canary, unattended=unattended)
    combined = out if not err else (err if not out else f"{out.rstrip()}\n{err}")
    return combined, code


def _diagnose_failure(stdout: str, stderr: str, exit_code: int, sink_hit: str, canary: str) -> tuple[str, str]:
    """Classify a failed PoC run and return (failure_kind, repair_hint) for harness repair."""
    combined = f"{stderr}\n{stdout}"
    if "timeout after" in stderr:
        return "timeout", "Execution timed out; ensure no network requests or blocking loops run."
    if "ImportError" in combined or "ModuleNotFoundError" in combined:
        return "import_error", "Stub the missing dependency in sys.modules before importing the target, or load the target module cleanly."
    if "422" in combined or "ValidationError" in combined or "Unprocessable Entity" in combined:
        return "http_validation", "Request/schema validation failed (422); match required query/body/header field names and types."
    if any(tok in combined for tok in ("OperationalError", "IntegrityError", "AttributeError", "TypeError", "KeyError")):
        return "db_or_mock_error", "Pre-sink harness/DB setup failed; initialize an in-memory DB/table or stub the missing attribute/key."
    if any(tok in combined for tok in ("SyntaxError", "IndentationError", "NameError")):
        return "syntax_error", "Fix the Python/JS syntax or undefined identifier in the PoC script."
    if exit_code == 0 and f"CANARY={canary}" in stdout and not sink_hit:
        return "no_sink_hit", "CANARY printed without passing through the target sink; route the canary into the vulnerable sink."
    return "runtime_error", "Inspect stderr/stdout and adjust the harness or payload so the canary reaches the target sink."


async def _approve(cand_id: str, script: str) -> bool:
    safe_id = sanitize_terminal(cand_id)
    print(f"\n--- PoC for {safe_id} ---\n{script}\n---")
    return await confirm(f"run this PoC for {safe_id}?")


_HOOKED_PREFIXES = (
    "eval", "exec", "os.system", "subprocess.", "open", "pickle.loads",
    "marshal.", "tarfile.", "zipfile.", "extractall", "xml.",
    "yaml.load", "Path.read_", "Path.write_", "pathlib.Path.read_", "pathlib.Path.write_", "requests.", "httpx.", "urllib.",
)


async def verify(
    session,
    cand: dict,
    repo: Path,
    model: str,
    effort: str,
    python: str | None = None,
    stream_fn=stream,
    stats=None,
    approve=None,
    *,
    max_tries: int = MAX_TRIES,
    diag: dict | None = None,
) -> dict | None:
    """Proof for one candidate, or None when no try prints the canary."""
    lang = cand.get("lang", "python")
    if lang == "javascript" and not shutil.which("node"):
        raise RuntimeError("node is not installed")
    canary = "qwm-" + secrets.token_hex(8)
    payload = {
        "vuln_type": cand["vuln_type"],
        "language": lang,
        "rule": cand["rule"],
        "file_line": f"{cand['file']}:{cand['line']}",
        "source": cand["source"],
        "sink": cand["sink"],
        "taint_path": cand["taint_path"],
        "exploit_strategy": cand["exploit_strategy"],
        "code_slice": cand.get("code_slice", ""),
        "repo": str(repo),
        "canary": canary,
    }
    need_sink = lang == "python" and python is None and cand["rule"].startswith(_HOOKED_PREFIXES)
    system = scanner_brief(
        "write and run a minimal proof-of-concept that makes the vulnerable code produce the canary"
    ) + "\n\n" + (JS_SYSTEM if lang == "javascript" else SYSTEM)
    last: dict[str, object] = {}
    last_incomplete = ""
    tries = max(1, max_tries)
    for attempt in range(1, tries + 1):
        user = json.dumps({**payload, "previous_attempt": last} if last else payload, ensure_ascii=False)
        reply = await stream_fn(
            session,
            [{"role": "system", "content": system},
             {"role": "user", "content": user}],
            sid=secrets.token_hex(16), model=model, effort=effort, temp=0.0, emit=lambda *_: None,
        )
        if stats is not None:
            stats["cost"] += _usage_cost(reply.usage, reply.model)[0]
        last_incomplete = getattr(reply, "incomplete", "") or ""
        script = _script(reply.text)
        if not script.strip():
            last = {
                "attempt": attempt,
                "exit_code": None,
                "failure_kind": "empty_reply",
                "repair_hint": "Previous response produced no code (likely exhausted output tokens in reasoning); output only the minimal Python script.",
                "stderr": "",
                "stdout": "",
                "script": "",
            }
            continue
        if approve is not None and not await approve(cand["id"], script):
            print(f"declined {cand['id']}: not run")
            return None
        stdout, stderr, code = await _run_detailed(script, repo, python, lang, canary=canary, unattended=(approve is None))
        sink_hit = ""
        kept_lines = []
        for ln in stdout.splitlines():
            if ln.startswith("QWM_SINK_HIT="):
                sink_hit = ln.split("=", 1)[1].strip()
            else:
                kept_lines.append(ln)
        clean_out = "\n".join(kept_lines) + ("\n" if stdout.endswith("\n") and kept_lines else "")
        if code == 0 and f"CANARY={canary}" in clean_out and (not need_sink or sink_hit):
            full_out = clean_out if not stderr else f"{clean_out.rstrip()}\n{stderr}"
            return {"poc": script, "canary": canary, "attempts": attempt, "output": full_out, "sink_hit": sink_hit}
        kind, hint = _diagnose_failure(clean_out, stderr, code, sink_hit, canary)
        last = {
            "attempt": attempt,
            "exit_code": code,
            "failure_kind": kind,
            "repair_hint": hint,
            "stderr": stderr[-1_500:],
            "stdout": clean_out[-1_000:],
            "script": script,
        }
    if diag is not None:
        diag[cand["id"]] = {
            "failure_kind": last.get("failure_kind", ""),
            "exit_code": last.get("exit_code"),
            "attempts": tries,
            "stderr": str(last.get("stderr", ""))[-400:],
            "incomplete": last_incomplete,
        }
    return None


async def run(
    cands: list[dict],
    repo: Path,
    model: str,
    effort: str,
    out_path: Path | None = None,
    python: str | None = None,
    session=None,
    stream_fn=stream,
    approve=None,
    *,
    max_tries: int = MAX_TRIES,
    stats: dict | None = None,
    diag: dict | None = None,
) -> list[dict]:
    own = session is None
    if own:
        session_cm = aiohttp.ClientSession(trust_env=True)
        session = await session_cm.__aenter__()
    failed = 0
    if stats is None:
        stats = {"cost": 0.0}
    else:
        stats.setdefault("cost", 0.0)
    results: list[dict | None] = [None] * len(cands)
    progress = Progress("poc", len(cands))
    sem = asyncio.Semaphore(_conc())
    lock = asyncio.Lock()
    approve_fn = None
    if approve is not None:
        async def approve_fn(cand_id, script):  # a PoC is shown and confirmed one at a time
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
                    proof = await verify(
                        session, cand, repo, model, effort, python, stream_fn, stats, approve_fn,
                        max_tries=max_tries, diag=diag,
                    )
                except Exception as e:  # one failed call must not throw away the whole run
                    failed += 1
                    progress.line(f"error {cand.get('id', '?')}: {e}")
                    return
                if proof is None:
                    progress.line(f"discarded {cand['id']}: no canary after {max(1, max_tries)} tries")
                    return
                results[i] = {**cand, **proof}
                if out_path is not None:  # after each proof, so a kill keeps the finished ones
                    _write(out_path, [r for r in results if r])
            finally:
                progress.finish()

    try:
        await asyncio.gather(*(one(i, c) for i, c in enumerate(cands)))
    finally:
        progress.close()
        if own:
            await session_cm.__aexit__(None, None, None)
    if out_path is not None and not cands:
        _write(out_path, [])
    kept = [r for r in results if r]
    print(f"total {len(cands)} / verified {len(kept)} / discarded {len(cands) - len(kept)} / errors {failed} · ${stats['cost']:.4f}")
    return kept


def selftest() -> None:
    with tempfile.TemporaryDirectory() as d:
        repo = Path(d) / "repo"
        repo.mkdir()
        (repo / "target.py").write_text("import nowhere\n\n\ndef run(value):\n    return eval(value)\n", encoding="utf-8")
        cand = {
            "id": "t1", "kind": "sink", "rule": "eval", "file": "target.py", "line": 5, "func_name": "run",
            "code_slice": "def run(value):\n    return eval(value)", "callers": [],
            "verdict": "CANDIDATE", "vuln_type": "code_injection", "source": "target.py:1", "sink": "target.py:5",
            "taint_path": ["value", "eval(value)"], "exploit_strategy": "pass a quoted string to run()",
        }

        seen_sys: list[str] = []

        def stream_of(*names):
            """Fake model: one reply per name; the canary comes from the request, as for the real model."""
            queue = list(names)

            async def fn(session, messages, **kw):
                seen_sys.append(messages[0]["content"])
                canary = json.loads(messages[1]["content"])["canary"]
                if not queue:
                    raise AssertionError("more tries than expected")
                script = {
                    "good": 'import target\nprint("CANARY=" + target.run(repr(%s)))' % json.dumps(canary),
                    "cheat": 'print("CANARY=" + %s)' % json.dumps(canary),
                    "wrong": 'print("CANARY=qwm-0000")',
                    "crash": "raise SystemExit(3)",
                }[queue.pop(0)]
                return Reply("```python\n" + script + "\n```", [], {"opencode": {"allowance": 0.01}}, 0.0, 0.0)

            return fn

        os.environ["QWM_API_KEY"], os.environ["AA_API_KEY"], os.environ["OPENAI_API_KEY"] = "secret-one", "secret-two", "secret-three"
        # first try proves it through eval, with the missing package mocked and no .pyc left in the repository
        proof = asyncio.run(verify(object(), cand, repo, "fake-model", "", stream_fn=stream_of("good")))
        assert proof and proof["attempts"] == 1 and proof["sink_hit"] == "eval" and "CANARY=" + proof["canary"] in proof["output"], proof
        assert "AUTHORIZED SECURITY ASSESSMENT" in seen_sys[0] and "malicious input" not in seen_sys[0], seen_sys[0]
        assert not (repo / "__pycache__").exists()
        # printing the canary directly without passing through eval is rejected
        assert asyncio.run(verify(object(), cand, repo, "fake-model", "", stream_fn=stream_of("cheat", "cheat", "cheat"))) is None
        # a crash and a wrong canary are fed back; the third try proves it
        proof = asyncio.run(verify(object(), cand, repo, "fake-model", "", stream_fn=stream_of("crash", "wrong", "good")))
        assert proof and proof["attempts"] == 3, proof
        # no canary after MAX_TRIES: discarded
        assert asyncio.run(verify(object(), cand, repo, "fake-model", "", stream_fn=stream_of("crash", "wrong", "crash"))) is None
        # a script the user turns down is never run, and the run stops for that candidate
        shown = []

        async def decline(cand_id, script):
            shown.append(script)
            return False

        assert asyncio.run(verify(object(), cand, repo, "fake-model", "", stream_fn=stream_of("good"), approve=decline)) is None
        assert shown and "target.run" in shown[0], shown
        # the run writes only the verified ones
        out = Path(d) / "verified.json"
        os.environ["QWM_CONCURRENCY"] = "1"  # the queue below is order-sensitive
        try:
            kept = asyncio.run(run([cand, {**cand, "id": "t2"}], repo, "fake-model", "", out, session=object(),
                                     stream_fn=stream_of("good", "crash", "wrong", "crash")))
        finally:
            os.environ.pop("QWM_CONCURRENCY", None)
        saved = json.loads(out.read_text(encoding="utf-8"))
        assert [k["id"] for k in kept] == ["t1"] and [k["id"] for k in saved] == ["t1"], (kept, saved)
        # non-allowlisted env vars (including API keys) never reach the script
        res = asyncio.run(_run('import os\nprint(os.environ.get("QWM_API_KEY"), os.environ.get("AA_API_KEY"), os.environ.get("OPENAI_API_KEY"))', repo, None))
        assert res == ("None None None\n", 0), res
        os.environ.pop("OPENAI_API_KEY", None)
        # a JavaScript candidate is proved with node when it is installed
        if shutil.which("node"):
            (repo / "target.js").write_text("function run(v) { return eval(v); }\nmodule.exports = {run};\n", encoding="utf-8")

            async def js_stream(session, messages, **kw):
                p = json.loads(messages[1]["content"])
                script = ("const t = require(%s);\n"
                          "console.log('CANARY=' + t.run(JSON.stringify(%s)));"
                          % (json.dumps(str(repo / "target.js")), json.dumps(p["canary"])))
                return Reply("```javascript\n" + script + "\n```", [], None, 0.0, 0.0)

            jscand = {**cand, "id": "j1", "lang": "javascript", "file": "target.js"}
            proof = asyncio.run(verify(object(), jscand, repo, "fake-model", "", stream_fn=js_stream))
            assert proof and f"CANARY={proof['canary']}" in proof["output"], proof
        # sandbox: off means no wrapper; a bwrap run still prints what the script prints
        os.environ["QWM_SANDBOX"] = "off"
        assert _sandbox(Path(d), repo) is None
        if shutil.which("bwrap"):
            os.environ["QWM_SANDBOX"] = "auto"
            assert _sandbox(Path(d), repo)[0].endswith("bwrap"), _sandbox(Path(d), repo)
            res = asyncio.run(_run('print("CANARY=sandboxed")', repo, None))
            assert res == ("CANARY=sandboxed\n", 0), res
            # the repository .env never shows its key inside the sandbox
            (repo / ".env").write_text("QWM_API_KEY=leaked\n", encoding="utf-8")
            script = ("import pathlib\ntry:\n    print(pathlib.Path(%s).read_text())\nexcept OSError:\n    print('blocked')"
                      % json.dumps(str(repo / ".env")))
            res = asyncio.run(_run(script, repo, None))
            assert "leaked" not in res[0], res
            (repo / ".env").unlink()
            # files in $HOME outside repo are also hidden
            with tempfile.TemporaryDirectory(prefix="qwm-home-", dir=tempfile.gettempdir()) as home_d:
                old_home = os.environ.get("HOME")
                os.environ["HOME"] = home_d
                try:
                    with tempfile.NamedTemporaryFile("w", dir=Path.home(), delete=False) as hf:
                        hf.write("home-secret\n")
                        hpath = Path(hf.name)
                    try:
                        script = ("import pathlib\ntry:\n    print(pathlib.Path(%s).read_text())\nexcept OSError:\n    print('blocked')"
                                  % json.dumps(str(hpath)))
                        res = asyncio.run(_run(script, repo, None))
                        assert "home-secret" not in res[0], res
                    finally:
                        hpath.unlink(missing_ok=True)
                finally:
                    if old_home is None:
                        os.environ.pop("HOME", None)
                    else:
                        os.environ["HOME"] = old_home
        # require fails closed when no sandbox tool is installed
        real_which = shutil.which
        shutil.which = lambda _: None
        os.environ["QWM_SANDBOX"] = "require"
        try:
            try:
                _sandbox(Path(d), repo)
            except RuntimeError:
                pass
            else:
                raise AssertionError("require ran without a sandbox tool")
        finally:
            shutil.which = real_which
            os.environ.pop("QWM_SANDBOX", None)
        assert _script("```python\nprint(1)\n```") == "print(1)" and _script("print(2)") == "print(2)"
        # candidates run concurrently: PoCs execute in parallel and keep the input order
        peak = live = 0

        async def slow_stream(session, messages, **kw):
            nonlocal peak, live
            live += 1
            peak = max(peak, live)
            await asyncio.sleep(0.05)
            live -= 1
            p = json.loads(messages[1]["content"])
            script = 'import target\nprint("CANARY=" + target.run(repr(%s)))' % json.dumps(p["canary"])
            return Reply("```python\n" + script + "\n```", [], None, 0.0, 0.0)

        os.environ["QWM_CONCURRENCY"] = "2"
        try:
            kept = asyncio.run(run([cand, {**cand, "id": "t3"}, {**cand, "id": "t4"}], repo, "fake-model", "",
                                   None, session=object(), stream_fn=slow_stream))
        finally:
            os.environ.pop("QWM_CONCURRENCY", None)
        assert peak == 2 and [k["id"] for k in kept] == ["t1", "t3", "t4"], (peak, kept)

        # interactive approvals never overlap: two PoCs are shown one at a time
        shown, live_approve, peak_approve = [], 0, 0

        async def slow_approve(cand_id, script):
            nonlocal live_approve, peak_approve
            live_approve += 1
            peak_approve = max(peak_approve, live_approve)
            await asyncio.sleep(0.02)
            live_approve -= 1
            shown.append(cand_id)
            return True

        os.environ["QWM_CONCURRENCY"] = "2"
        try:
            kept = asyncio.run(run([cand, {**cand, "id": "t5"}], repo, "fake-model", "", None, session=object(),
                                   stream_fn=stream_of("good", "good"), approve=slow_approve))
        finally:
            os.environ.pop("QWM_CONCURRENCY", None)
        assert peak_approve == 1 and [k["id"] for k in kept] == ["t1", "t5"], (peak_approve, kept, shown)

        # a confirmation prompt owns the terminal: stage output is held until the answer
        from .progress import Progress, quiet
        held = io.StringIO()
        with contextlib.redirect_stdout(held):
            progress = Progress("t", 2)
            quiet(True)
            progress.line("held line")
            assert "held line" not in held.getvalue()
            quiet(False)
        assert "held line" in held.getvalue()

        # end to end: slice -> triage -> poc -> report, one fake model answers all four stages
        from . import slice as sl
        from .report import run as report_run
        from .triage import run as triage_run

        with tempfile.TemporaryDirectory() as d2:
            er = Path(d2) / "repo"
            er.mkdir()
            (er / "target.py").write_text("def run(value):\n    return eval(value)\n", encoding="utf-8")
            cands = sl.scan(er)
            assert len(cands) == 1 and cands[0]["rule"] == "eval", cands
            stage = {"n": 0}

            async def pipeline(session, messages, **kw):
                stage["n"] += 1
                if stage["n"] == 1:  # triage
                    return Reply(json.dumps({
                        "verdict": "CANDIDATE", "vuln_type": "code_injection", "source": "target.py:1",
                        "sink": "target.py:2", "taint_path": ["value", "eval(value)"],
                        "exploit_strategy": "call run() with a print expression",
                    }), [], None, 0.0, 0.0)
                if stage["n"] == 2:  # poc
                    canary = json.loads(messages[1]["content"])["canary"]
                    script = "import target\nprint('CANARY=' + target.run(repr(%s)))" % json.dumps(canary)
                    return Reply("```python\n" + script + "\n```", [], None, 0.0, 0.0)
                return Reply(json.dumps({  # report
                    "severity": "High", "summary": "run() evals caller input.",
                    "patch": "--- a/target.py\n+++ b/target.py\n@@ -1,2 +1,2 @@\n def run(value):\n-    return eval(value)\n+    return value\n",
                    "cvss": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"},
                }), [], None, 0.0, 0.0)

            async def ok(*a):
                return True

            kept = asyncio.run(triage_run(cands, "fake", "", Path(d2) / "triage.json", session=object(), stream_fn=pipeline))
            assert [c["verdict"] for c in kept] == ["CANDIDATE"], kept
            proved = asyncio.run(run(kept, er, "fake", "", Path(d2) / "verified.json", session=object(),
                                         stream_fn=pipeline, approve=ok))
            assert proved and proved[0]["canary"] in proved[0]["output"], proved
            reports = asyncio.run(report_run(proved, er, "fake", "", Path(d2) / "reports", session=object(), stream_fn=pipeline))
            assert len(reports) == 1 and "target.py" in reports[0].read_text(encoding="utf-8"), reports
            assert (Path(d2) / "reports" / "report.sarif").is_file()

        # harness repair loop: ImportError / 422 on stderr triggers retry with structured failure_kind & repair_hint
        seen_prev: list[dict] = []
        repair_q = [
            "import sys\nsys.stderr.write('ImportError: cannot import name db\\n')\nraise SystemExit(1)",
            'import target\nprint("CANARY=" + target.run(repr(%s)))',
        ]

        async def repair_stream(session, messages, **kw):
            req = json.loads(messages[1]["content"])
            if "previous_attempt" in req:
                seen_prev.append(req["previous_attempt"])
            body = repair_q.pop(0)
            if "%s" in body:
                body = body % json.dumps(req["canary"])
            return Reply("```python\n" + body + "\n```", [], None, 0.0, 0.0)

        rep_proof = asyncio.run(verify(object(), cand, repo, "fake-model", "", stream_fn=repair_stream, max_tries=2))
        assert rep_proof and rep_proof["attempts"] == 2 and rep_proof["sink_hit"] == "eval", rep_proof
        assert seen_prev and seen_prev[0]["failure_kind"] == "import_error" and "ImportError" in seen_prev[0]["stderr"], seen_prev
        assert _diagnose_failure("", "HTTP 422 Unprocessable Entity", 1, "", "x")[0] == "http_validation"

        # empty reply skips subprocess execution, records empty_reply in diag/previous_attempt, and retries
        empty_prev: list[dict] = []
        empty_q = ["", 'import target\nprint("CANARY=" + target.run(repr(%s)))']

        async def empty_stream(session, messages, **kw):
            req = json.loads(messages[1]["content"])
            if "previous_attempt" in req:
                empty_prev.append(req["previous_attempt"])
            body = empty_q.pop(0)
            if "%s" in body:
                body = body % json.dumps(req["canary"])
            return Reply(body, [], None, 0.0, 0.0, incomplete="max_output_tokens" if not body else "")

        d_map: dict = {}
        assert asyncio.run(verify(object(), cand, repo, "fake-model", "", stream_fn=lambda *a, **k: asyncio.sleep(0, result=Reply("", [], None, 0.0, 0.0, incomplete="max_output_tokens")), max_tries=1, diag=d_map)) is None
        assert d_map[cand["id"]]["failure_kind"] == "empty_reply" and d_map[cand["id"]]["incomplete"] == "max_output_tokens", d_map
        ok_empty = asyncio.run(verify(object(), cand, repo, "fake-model", "", stream_fn=empty_stream, max_tries=2))
        assert ok_empty and ok_empty["attempts"] == 2 and empty_prev and empty_prev[0]["failure_kind"] == "empty_reply", (ok_empty, empty_prev)

        # _script strips leaked DSML tags (including <｜DSML｜ calls>)
        assert _script('<｜DSML｜ calls><｜DSML｜ invoke name="x"></｜DSML｜ invoke></｜DSML｜ calls>') == ""
        assert _script("```python\nprint(1)\n```\n<｜DSML｜ calls>\n</｜DSML｜ parameter>") == "print(1)"

        # RUNNER preserves pickling of wrapped functions and detects canary in open().read() / Path.read_text()
        secret = repo / "secret.txt"
        secret.write_text("token=QWM_CANARY_READ_123", encoding="utf-8")
        p_out, p_err, p_rc = asyncio.run(_run_detailed(
            f"import pickle\npickle.dumps(open)\ndata = open({str(secret)!r}).read()\nprint('CANARY=' + data)",
            repo,
            None,
            canary="QWM_CANARY_READ_123",
        ))
        assert p_rc == 0 and "QWM_SINK_HIT=open" in p_out, (p_rc, p_out, p_err)
        p_out2, p_err2, p_rc2 = asyncio.run(_run_detailed(
            f"import pathlib\nprint('CANARY=' + pathlib.Path({str(secret)!r}).read_text())",
            repo,
            None,
            canary="QWM_CANARY_READ_123",
        ))
        assert p_rc2 == 0 and "QWM_SINK_HIT=Path." in p_out2, (p_rc2, p_out2, p_err2)
    print("selftest ok")


async def _amain(args) -> None:
    if not os.getenv("QWM_API_KEY", "").strip():
        raise SystemExit("qwm: QWM_API_KEY is not set; put it in ~/.config/qwm/.env or export it")
    cands = _cap([c for c in json.loads(Path(args.input).read_text(encoding="utf-8")) if c.get("verdict") in ("CANDIDATE", "VULNERABLE")])
    await run(cands, Path(args.repo).resolve(), args.model, _effort(args.effort), Path(args.output), args.python,
              approve=None if args.yes else _approve, max_tries=args.max_tries)


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m qwm.poc", description=__doc__.splitlines()[0])
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--effort", default=EFFORT)
    ap.add_argument("--input", default=".qwm/triage.json")
    ap.add_argument("--output", default=".qwm/verified.json")
    ap.add_argument("--repo", default=".", help="repository root the candidates were found in")
    ap.add_argument("--python", default=None, help="interpreter with the target's dependencies; default mocks missing imports")
    ap.add_argument("--max-tries", type=int, default=MAX_TRIES, help="max harness-repair attempts per candidate")
    ap.add_argument("--yes", action="store_true", help="run every script without asking; review the scripts yourself")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest()
        return
    asyncio.run(_amain(args))


if __name__ == "__main__":
    main()

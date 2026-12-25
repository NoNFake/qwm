"""Deterministic recon for white-box audits: list sink and authz candidates. No LLM calls.

Python is parsed with ast; JavaScript (.js/.mjs/.cjs) is matched with regexes, so its slice is a
code window and its callers are unknown.
Usage: python -m qwm.slice [path]   writes .qwm/candidates.json
"""
import argparse, ast, contextlib, hashlib, json, re, shutil, subprocess, tempfile, warnings
from pathlib import Path

SKIP = {".venv", "venv", ".git", "__pycache__", "tests", "node_modules"}
MAX_SCAN_FILE = 2_000_000  # bytes; a generated file this big is noise, not a hand-written sink
MAX_SLICE_CHARS = 8_000
ROUTES = {"get", "post", "put", "patch", "delete", "route", "api_route", "websocket", "head", "options", "webhook"}
ENTRY_DECORATORS = {"command", "task", "shared_task", "consumer", "subscribe", "on_message", "handler", "endpoint", "action", "view"}
HTTP_METHODS = {"do_GET", "do_POST", "do_PUT", "do_DELETE", "do_PATCH", "do_HEAD"}
FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
SQL_CALLS = ("execute", "executemany", "executescript")

JS_SUFFIXES = (".js", ".mjs", ".cjs")
JS_SINKS = (
    (re.compile(r"\bchild_process\.(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\("), "child_process"),
    (re.compile(r"(?<![\w.])eval\s*\("), "eval"),
    (re.compile(r"\bnew\s+Function\s*\("), "new Function"),
    (re.compile(r"\b(?:innerHTML|outerHTML)\s*="), "innerHTML"),
    (re.compile(r"\bdocument\.write(?:ln)?\s*\("), "document.write"),
    (re.compile(r"\b(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream)\s*\("), "fs"),
    (re.compile(r"\brequire\s*\(\s*[^'\"\s)]"), "dynamic require"),
    (re.compile(r"\bfetch\s*\(\s*[^'\"\s)]"), "ssrf"),
    (re.compile(r"\baxios\.(?:get|post|put|patch|delete|request)\s*\(\s*[^'\"\s)]"), "ssrf"),
    (re.compile(r"\.(?:query|execute)\s*\(\s*(?:`[^`]*\$\{|[^'\"\s)]*\+)"), "sql:query"),
)
JS_ROUTE = re.compile(r"\.(?:get|post|put|patch|delete|all|use)\s*\(\s*['\"][^'\"]*:(\w+)")


def _name(node) -> str:
    """Dotted callee name: subprocess.run; Path(...).read_text -> Path.read_text."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _name(node.func)
    return ""


def _assigns(fn) -> dict:
    """Local name -> value for simple assignments in a function; the SQL rule uses it to see f-strings."""
    return {
        t.id: n.value
        for n in ast.walk(fn)
        if isinstance(n, ast.Assign)
        for t in n.targets
        if isinstance(t, ast.Name)
    }


def _dynamic(node, assigns: dict, depth: int = 0) -> bool:
    """True when a value is built at runtime: f-string, % or +, .format(), or a local name bound to one."""
    if depth > 3:
        return False
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call):
        name = _name(node.func).split(".")[-1]
        if name == "format":
            return True
        if name == "text" and node.args:
            return _dynamic(node.args[0], assigns, depth + 1)
    if isinstance(node, ast.Name) and node.id in assigns:
        return _dynamic(assigns[node.id], assigns, depth + 1)
    return False


def _aliases(tree) -> dict[str, str]:
    """Map imported local names to their full module/symbol paths."""
    out: dict[str, str] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.asname:
                    out[a.asname] = a.name
        elif isinstance(n, ast.ImportFrom) and n.module:
            for a in n.names:
                if a.name != "*":
                    out[a.asname or a.name] = f"{n.module}.{a.name}"
    return out


def _resolve(fn: str, aliases: dict[str, str]) -> str:
    if not aliases or not fn:
        return fn
    head, _, tail = fn.partition(".")
    if head in aliases:
        base = aliases[head]
        return f"{base}.{tail}" if tail else base
    return fn


def _rule(call: ast.Call, assigns: dict | None = None, aliases: dict[str, str] | None = None) -> str | None:
    """Sink rule for a call, or None when the call is not a sink."""
    fn = _resolve(_name(call.func), aliases or {})
    kw = {k.arg: k.value for k in call.keywords}
    # shortcut: SQL is a sink only when its text is built at runtime, so a parameterised query
    # with a literal is not flagged; a string built in another function or module is missed
    if fn.split(".")[-1] in SQL_CALLS and call.args and _dynamic(call.args[0], assigns or {}):
        return f"sql:{fn.split('.')[-1]}"
    if fn.startswith(("subprocess.", "requests.", "httpx.")) and fn.split(".")[-1] not in ("Session", "AsyncClient", "Client"):
        return fn
    if fn == "urllib.request.urlopen":
        return fn
    if fn.startswith("aiohttp.ClientSession.") and fn.split(".")[-1] in ("get", "post", "put", "patch", "delete", "request"):
        return fn
    if fn in ("render_template_string", "flask.render_template_string", "jinja2.Template"):
        return fn
    if fn in (
        "xml.etree.ElementTree.fromstring", "xml.etree.ElementTree.parse",
        "lxml.etree.fromstring", "lxml.etree.parse", "xml.sax.parseString",
    ):
        return fn
    if fn in ("os.system", "eval", "exec", "pickle.loads", "marshal.loads", "shelve.open", "jsonpickle.decode"):
        return fn
    # shortcut: static open("config.json") is skipped by name only
    # -> a literal with format placeholders still needs a check
    if fn == "open" and not (call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str)):
        return fn
    if fn == "yaml.load" and not _name(kw.get("Loader")).endswith("SafeLoader"):
        return fn
    if fn == "torch.load" and not (isinstance(kw.get("weights_only"), ast.Constant) and kw["weights_only"].value is True):
        return fn
    # shortcut: extractall is matched on any receiver (tar.extractall, zf.extractall)
    # -> track the variable assigned from tarfile.open / zipfile.ZipFile
    if fn.split(".")[-1] == "extractall":
        return fn
    # shortcut: Path.read_*/write_* is matched only on a direct Path(...) chain
    # -> p.read_text() where p is a variable needs local type inference
    if fn.startswith(("Path.read_", "Path.write_", "pathlib.Path.read_", "pathlib.Path.write_")):
        return fn
    return None


def _authz(fn) -> str | None:
    """The id-like argument of a route handler, or None when the function is not one."""
    # shortcut: a route is any decorator whose last name is get/post/.../route
    # -> check that the receiver is a known router object of the framework
    if not any(_name(d).split(".")[-1] in ROUTES for d in fn.decorator_list):
        return None
    for a in [*fn.args.args, *fn.args.kwonlyargs]:
        if a.arg in ("self", "cls"):
            continue
        # shortcut: id-like is decided by the argument name
        # -> compare with the path parameters of the decorator
        if a.arg in ("id", "pk") or a.arg.endswith(("_id", "_pk")) or "uuid" in a.arg or "slug" in a.arg:
            return a.arg
    return None


def _funcs(tree) -> list:
    return [n for n in ast.walk(tree) if isinstance(n, FUNC)]


def _src(lines: list[str], fn) -> str:
    """Line-numbered source of a function with its decorators."""
    start = min((d.lineno for d in fn.decorator_list), default=fn.lineno)
    end = fn.end_lineno or fn.lineno
    return "\n".join(f"L{n}: {lines[n - 1]}" for n in range(start, end + 1))


def _sinks(node, fn, out: list, assigns: dict | None = None, aliases: dict[str, str] | None = None) -> None:
    """Collect (call, rule, enclosing function) for sinks; the innermost function wins."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, FUNC):
            _sinks(child, child, out, _assigns(child), aliases)
            continue
        if isinstance(child, ast.Call) and (rule := _rule(child, assigns, aliases)):
            out.append((child, rule, fn))
        _sinks(child, fn, out, assigns, aliases)


def _django_routes(tree, aliases: dict[str, str]) -> list[ast.Call]:
    out: list[ast.Call] = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and _resolve(_name(n.func), aliases).split(".")[-1] in ("path", "re_path"):
            if n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                pat = n.args[0].value
                if "<" in pat and ">" in pat:
                    out.append(n)
    return out


def _django_entry_names(tree, aliases: dict[str, str]) -> set[str]:
    """Callable/view names registered via Django path()/re_path()."""
    out: set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and _resolve(_name(n.func), aliases).split(".")[-1] in ("path", "re_path"):
            view = n.args[1] if len(n.args) >= 2 else next((kw.value for kw in n.keywords if kw.arg == "view"), None)
            if view is None:
                continue
            vname = _name(view)
            parts = [p for p in vname.split(".") if p and p != "as_view"]
            if parts:
                out.add(parts[-1])
    return out


def _is_main_guard(node: ast.If) -> bool:
    test = node.test
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or not isinstance(test.ops[0], ast.Eq):
        return False
    left, right = test.left, test.comparators[0]
    vals = {
        left.id if isinstance(left, ast.Name) else (left.value if isinstance(left, ast.Constant) else None),
        right.id if isinstance(right, ast.Name) else (right.value if isinstance(right, ast.Constant) else None),
    }
    return vals == {"__name__", "__main__"}


def _is_cli_entry(fn) -> bool:
    if fn.name in ("main", "cli"):
        return True
    for n in ast.walk(fn):
        if isinstance(n, ast.Call) and _name(n.func).split(".")[-1] == "ArgumentParser":
            return True
        if isinstance(n, ast.Attribute) and _name(n) == "sys.argv":
            return True
    return False


def _js_slice(lines: list[str], line: int) -> str:
    """A line-numbered window around the match: enough context for triage, no JS parser available."""
    lo = max(1, line - 20)
    hi = min(len(lines), line + 20)
    return "\n".join(f"L{n}: {lines[n - 1]}" for n in range(lo, hi + 1))


def _js(files: list[tuple[str, str]]) -> list[dict]:
    """Regex candidates in JS files; callers and function names are not resolved."""
    out = []
    for rel, src in files:
        lines = src.splitlines()
        for n, text in enumerate(lines, 1):
            hits = [(rule, m.start()) for rx, rule in JS_SINKS if (m := rx.search(text))]
            if m := JS_ROUTE.search(text):
                hits.append((f"authz:{m.group(1)}", m.start()))
            for rule, col in hits:
                out.append({
                    "id": hashlib.sha1(f"{rel}:{n}:{col}:{rule}".encode()).hexdigest()[:8],
                    "kind": "authz" if rule.startswith("authz:") else "sink",
                    "rule": rule, "file": rel, "line": n, "func_name": "",
                    "code_slice": _js_slice(lines, n), "callers": [], "lang": "javascript",
                })
    return out


def scan(root: Path, *, reachable_only: bool = False) -> list[dict]:
    """Candidates in every Python and JS file under root, sorted by file and line."""
    # shortcut: the skipped directories are a fixed set
    # -> read them from the target's .gitignore or a config
    files, funcs, js = {}, [], []
    for p in sorted(p for ext in ("py", *[s[1:] for s in JS_SUFFIXES]) for p in root.rglob(f"*.{ext}")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink() or (SKIP & set(p.relative_to(root).parts)):
            continue
        try:
            if p.stat().st_size > MAX_SCAN_FILE:
                continue
            src = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if p.suffix != ".py":
            js.append((rel, src))
            continue
        try:
            with warnings.catch_warnings():  # a target file's invalid escape is not our warning to print
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(src)
        except (SyntaxError, ValueError):
            continue
        files[rel] = (src, tree)
        funcs += [(rel, f) for f in _funcs(tree)]

    # Build caller index, forward call graph, and external entry points for reachability filtering.
    callers_by: dict[str, set[str]] = {}
    local_fids: dict[str, dict[str, str]] = {}
    funcs_by_name: dict[str, list[str]] = {}
    func_obj: dict[str, tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    for rel, g in funcs:
        fid = f"{rel}:{g.name}"
        local_fids.setdefault(rel, {})[g.name] = fid
        funcs_by_name.setdefault(g.name, []).append(fid)
        func_obj[fid] = (rel, g)

    callees_of: dict[str, set[str]] = {}
    for rel, g in funcs:
        g_fid = f"{rel}:{g.name}"
        for c in ast.walk(g):
            if isinstance(c, ast.Call) and (callee := _name(c.func)):
                callers_by.setdefault(callee, set()).add(g_fid)
                short = callee.split(".")[-1]
                if short in local_fids.get(rel, {}):
                    callees_of.setdefault(g_fid, set()).add(local_fids[rel][short])
                elif short in funcs_by_name:
                    callees_of.setdefault(g_fid, set()).update(funcs_by_name[short])

    django_views: set[str] = set()
    main_calls: set[str] = set()
    for _rel, (_, tree) in files.items():
        aliases = _aliases(tree)
        django_views |= _django_entry_names(tree, aliases)
        for stmt in tree.body:
            if isinstance(stmt, ast.If) and _is_main_guard(stmt):
                for c in ast.walk(stmt):
                    if isinstance(c, ast.Call) and (cn := _name(c.func)):
                        main_calls.add(cn.split(".")[-1])

    entry_points: set[str] = set()
    entry_tags = ROUTES | ENTRY_DECORATORS
    for rel, g in funcs:
        g_fid = f"{rel}:{g.name}"
        if (
            any(_name(d).split(".")[-1] in entry_tags for d in g.decorator_list)
            or g.name in HTTP_METHODS
            or g.name in django_views
            or g.name in main_calls
            or _is_cli_entry(g)
        ):
            entry_points.add(g_fid)

    entry_points_of: dict[str, set[str]] = {}
    for ep in entry_points:
        seen_ep: set[str] = set()
        queue = [ep]
        while queue:
            cur = queue.pop(0)
            if cur in seen_ep:
                continue
            seen_ep.add(cur)
            entry_points_of.setdefault(cur, set()).add(ep)
            for nxt in callees_of.get(cur, ()):
                if nxt not in seen_ep:
                    queue.append(nxt)

    by_file = {rel: _funcs(tree) for rel, (_, tree) in files.items()}
    has_entries = bool(entry_points)

    out = []
    for rel, (src, tree) in files.items():
        lines = src.splitlines()
        aliases = _aliases(tree)
        found = []
        _sinks(tree, None, found, aliases=aliases)
        cands = [(c.lineno, "sink", rule, fn, c) for c, rule, fn in found]
        cands += [(f.lineno, "authz", f"authz:{arg}", f, f) for f in by_file[rel] if (arg := _authz(f))]
        cands += [(c.lineno, "authz", "authz:url_param", None, c) for c in _django_routes(tree, aliases)]
        for line, kind, rule, fn, node in sorted(cands, key=lambda c: c[0]):
            name = fn.name if fn else "<module>"
            fid = f"{rel}:{name}" if fn else ""
            eps = sorted(entry_points_of.get(fid, ())) if fn else ["<module>"]
            reachable = (
                True if (kind == "authz" or not fn)
                else (bool(eps) if has_entries else not fn.name.startswith("_"))
            )
            if reachable_only and not reachable:
                continue
            local = {f.name: f for f in by_file[rel] if f is not fn}
            helpers: list[str] = []
            cross_helpers: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]] = []
            seen_cross: set[str] = set()
            if fn:
                calls = sorted((c for c in ast.walk(fn) if isinstance(c, ast.Call)), key=lambda c: c.lineno)
                for c in calls:
                    h = _name(c.func).split(".")[-1]
                    if h in local and h not in helpers:
                        helpers.append(h)
                    elif h not in local and len(funcs_by_name.get(h, [])) == 1:
                        tfid = funcs_by_name[h][0]
                        if tfid != fid and tfid not in seen_cross:
                            seen_cross.add(tfid)
                            cross_helpers.append(func_obj[tfid])
            parts = [_src(lines, f) for f in [fn, *(local[h] for h in helpers[:4])] if f]
            for orel, ofn in cross_helpers[:2]:
                olns = files[orel][0].splitlines()
                parts.append(f"# {orel}\n{_src(olns, ofn)}")
            if not fn:
                lo = max(1, node.lineno - 5)
                hi = min(len(lines), (getattr(node, "end_lineno", None) or node.lineno) + 5)
                parts = ["\n".join(f"L{n}: {lines[n - 1]}" for n in range(lo, hi + 1))]
            code_slice = "\n\n".join(parts)
            if len(code_slice) > MAX_SLICE_CHARS:
                code_slice = code_slice[:MAX_SLICE_CHARS] + "\n# ... truncated"
            # shortcut: only name(), self.name() and cls.name() count as callers, so obj.name() is missed
            # -> resolve the receiver type to count it
            callers = sorted(
                (
                    callers_by.get(name, set())
                    | callers_by.get(f"self.{name}", set())
                    | callers_by.get(f"cls.{name}", set())
                ) - {f"{rel}:{name}"}
            ) if fn else []
            out.append({
                "id": hashlib.sha1(f"{rel}:{line}:{node.col_offset}:{rule}".encode()).hexdigest()[:8],
                "kind": kind,
                "rule": rule,
                "file": rel,
                "line": line,
                "func_name": name,
                "code_slice": code_slice,
                "callers": callers,
                "entry_points": eps,
                "reachable": reachable,
                "lang": "python",
            })
    out += _js(js)
    return sorted(out, key=lambda c: (c["file"], c["line"]))


_LANG_BY_EXT = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".go": "go", ".java": "java",
    ".php": "php", ".rs": "rust", ".rb": "ruby", ".sol": "solidity",
}


def from_sarif(sarif_path: Path, root: Path) -> list[dict]:
    """Convert SARIF 2.1.0 findings (e.g. semgrep, gitleaks) into qwm candidates."""
    try:
        data = json.loads(sarif_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    base = root.resolve()
    out: list[dict] = []
    for run_obj in data.get("runs") or []:
        for res in run_obj.get("results") or []:
            rule = str(res.get("ruleId") or "sarif")
            loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {})
            uri = str(((loc.get("artifactLocation") or {}).get("uri") or "")).removeprefix("file://")
            if not uri:
                continue
            line = max(1, int(((loc.get("region") or {}).get("startLine") or 1)))
            target = (base / uri).resolve()
            rel = uri
            code_slice = ""
            if target.is_relative_to(base) and target.is_file():
                rel = target.relative_to(base).as_posix()
                with contextlib.suppress(OSError):
                    code_slice = _js_slice(target.read_text(encoding="utf-8", errors="replace").splitlines(), line)
            kind = "authz" if ("authz" in rule.lower() or "idor" in rule.lower()) else "sink"
            lang = _LANG_BY_EXT.get(Path(rel).suffix.lower(), Path(rel).suffix.lstrip(".") or "text")
            out.append({
                "id": hashlib.sha1(f"{rel}:{line}:0:{rule}".encode()).hexdigest()[:8],
                "kind": kind,
                "rule": rule,
                "file": rel,
                "line": line,
                "func_name": "",
                "code_slice": code_slice,
                "callers": [],
                "lang": lang,
            })
    return out


def run_external(root: Path) -> list[dict]:
    """Run installed external SAST/secret scanners (semgrep, gitleaks) into SARIF and convert."""
    root = root.resolve()
    out: list[dict] = []
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        if semgrep := shutil.which("semgrep"):
            sf = tmp / "semgrep.sarif"
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                subprocess.run(
                    [semgrep, "--config", "auto", "--metrics=off", "--sarif", "--quiet", "-o", str(sf), "--", str(root)],
                    capture_output=True, text=True, timeout=120,
                )
            if sf.is_file():
                out += from_sarif(sf, root)
        if gitleaks := shutil.which("gitleaks"):
            gf = tmp / "gitleaks.sarif"
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                subprocess.run(
                    [gitleaks, "detect", f"--source={root}", "--no-git", "--report-format", "sarif", "--report-path", str(gf)],
                    capture_output=True, text=True, timeout=120,
                )
            if gf.is_file():
                out += from_sarif(gf, root)
    return out


def merge_cands(*lists: list[dict]) -> list[dict]:
    """Merge candidate lists, deduplicating by (file, line, rule)."""
    seen: set[tuple[str, int, str]] = set()
    merged: list[dict] = []
    for lst in lists:
        for c in lst:
            key = (str(c.get("file", "")), int(c.get("line", 0)), str(c.get("rule", "")))
            if key not in seen:
                seen.add(key)
                merged.append(c)
    return sorted(merged, key=lambda c: (c["file"], c["line"]))


def write(cands: list[dict], out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".tmp")
    tmp.write_text(json.dumps(cands, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(out)  # a kill must not leave a half-written candidates.json


FIXTURE = '''\
import subprocess, yaml, torch
from fastapi import APIRouter

router = APIRouter()


def build(cmd):
    return cmd.split()


def run_job(name):
    return subprocess.run(build(name), shell=True)


def safe(data):
    return yaml.safe_load(data), torch.load("m.pt", weights_only=True)


class Worker:
    def handle(self, name):
        return subprocess.run(build(name), shell=True)

    def go(self, name):
        return self.handle(name)


@router.get("/users/{user_id}")
def read_user(user_id):
    return {"id": user_id}


def caller():
    return run_job("ls")


def other():
    return Worker().handle("x")
'''


def selftest() -> None:
    def rules(code: str) -> list[str]:
        return [r for n in ast.walk(ast.parse(code)) if isinstance(n, ast.Call) and (r := _rule(n))]

    assert rules("yaml.load(x)") == ["yaml.load"]
    assert rules("yaml.load(x, Loader=yaml.SafeLoader)") == []
    assert rules("torch.load('m')") == ["torch.load"]
    assert rules("torch.load('m', weights_only=True)") == []
    assert rules("Path(p).write_text(s)") == ["Path.write_text"]
    assert rules("os.system(c); eval(c); pickle.loads(b)") == ["os.system", "eval", "pickle.loads"]
    assert rules("tar.extractall(); zf.extractall()") == ["tar.extractall", "zf.extractall"]
    assert rules("len(x) + json.dumps(y)") == []
    assert rules("requests.Session(); httpx.Client(); httpx.AsyncClient()") == []
    assert rules("requests.get(url); httpx.post(url)") == ["requests.get", "httpx.post"]
    assert rules("open('config.json')") == []
    assert rules("open(path)") == ["open"]
    assert rules("open(f'data/{name}')") == ["open"]
    # SQL is a sink only when its text is built at runtime
    assert rules("db.session.execute(f'SELECT {x}')") == ["sql:execute"]
    assert rules("cursor.execute('SELECT %s' % name)") == ["sql:execute"]
    assert rules("cursor.execute('SELECT {}'.format(name))") == ["sql:execute"]
    assert rules("cursor.execute('SELECT ?', (name,))") == []
    assert rules("db.session.execute(text('SELECT 1'))") == []
    assert rules("db.session.execute(text(f'SELECT {x}'))") == ["sql:execute"]

    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "app.py").write_text(FIXTURE, encoding="utf-8")
        (Path(d) / "app.mjs").write_text(
            "import child_process from 'child_process';\n\n"
            "export function run(cmd) {\n  return child_process.exec(cmd);\n}\n\n"
            "app.get('/users/:userId', (req, res) => res.json({}));\n"
            "document.body.innerHTML = req.query.q;\n",
            encoding="utf-8")
        (Path(d) / "tests").mkdir()
        (Path(d) / "tests" / "test_app.py").write_text("import os\nos.system('x')\n", encoding="utf-8")
        cands = scan(Path(d))
        out = Path(d) / "candidates.json"
        write(cands, out)
        assert json.loads(out.read_text(encoding="utf-8")) == cands
    js = [c for c in cands if c["lang"] == "javascript"]
    py = [c for c in cands if c["lang"] == "python"]
    assert [(c["kind"], c["rule"]) for c in js] == [
        ("sink", "child_process"), ("authz", "authz:userId"), ("sink", "innerHTML"),
    ], js
    assert [c["line"] for c in js] == [4, 7, 8] and all(c["callers"] == [] for c in js), js
    assert "child_process.exec" in js[0]["code_slice"], js
    assert [(c["kind"], c["rule"], c["func_name"]) for c in py] == [
        ("sink", "subprocess.run", "run_job"),
        ("sink", "subprocess.run", "handle"),
        ("authz", "authz:user_id", "read_user"),
    ], py
    sink, method, authz = py
    assert sink["file"] == "app.py" and sink["line"] == 12, sink
    assert sink["callers"] == ["app.py:caller"], sink["callers"]
    assert "def build(cmd)" in sink["code_slice"] and "def run_job(name)" in sink["code_slice"]
    # self.handle() counts as a caller, Worker().handle() does not
    assert method["callers"] == ["app.py:go"], method["callers"]
    assert "@router.get" in authz["code_slice"] and authz["callers"] == []
    assert len({c["id"] for c in cands}) == 6
    # two sinks of the same rule on one line get different ids
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "a.py").write_text("import subprocess\ndef f(a, b):\n    subprocess.run(a); subprocess.run(b)\n", encoding="utf-8")
        two = scan(Path(d))
    assert len(two) == 2 and len({c["id"] for c in two}) == 2, two
    # a query built in a local variable is still a sink: the SQL rule reads the assignment
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "db.py").write_text(
            "from sqlalchemy import text\n\n"
            "def find_user(db, name):\n"
            "    query = f\"SELECT * FROM users WHERE name = '{name}'\"\n"
            "    return db.session.execute(text(query))\n",
            encoding="utf-8")
        sql = scan(Path(d))
    assert [(c["rule"], c["func_name"]) for c in sql] == [("sql:execute", "find_user")], sql
    # import aliases, extra rules (SSRF, SSTI, XXE, deser), Django url params, and SARIF import
    alias_code = (
        "import subprocess as sp, urllib.request\n"
        "from flask import render_template_string\n"
        "from xml.etree import ElementTree as ET\n"
        "import marshal\n"
        "def h(x):\n"
        "    sp.run(x); urllib.request.urlopen(x); render_template_string(x); ET.fromstring(x); marshal.loads(x)\n"
    )
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "mod.py").write_text(alias_code, encoding="utf-8")
        (root / "urls.py").write_text("from django.urls import path\nurlpatterns = [path('items/<int:pk>/', v)]\n", encoding="utf-8")
        (root / "app.ts").write_text("function f(u: string) { return fetch(u); }\n", encoding="utf-8")
        sarif_p = root / "ext.sarif"
        sarif_p.write_text(json.dumps({
            "version": "2.1.0",
            "runs": [{"results": [{"ruleId": "ts.ssrf", "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "app.ts"}, "region": {"startLine": 1}}}]}]}],
        }), encoding="utf-8")
        ac = scan(root)
        rules_found = {c["rule"] for c in ac}
        assert {
            "subprocess.run", "urllib.request.urlopen", "flask.render_template_string",
            "xml.etree.ElementTree.fromstring", "marshal.loads", "authz:url_param",
        } <= rules_found, rules_found
        sc = from_sarif(sarif_p, root)
        assert len(sc) == 1 and sc[0]["lang"] == "typescript" and "fetch(u)" in sc[0]["code_slice"], sc
        assert len(merge_cands(ac, sc, sc)) == len(ac) + len(sc)
    # oversized functions are capped so triage/poc prompts stay bounded
    with tempfile.TemporaryDirectory() as d:
        pad = "\n".join(f"    x_{i} = {i}" for i in range(800))
        (Path(d) / "big.py").write_text(f"def big(v):\n{pad}\n    return eval(v)\n", encoding="utf-8")
        big_cands = scan(Path(d))
    assert len(big_cands) == 1 and len(big_cands[0]["code_slice"]) <= MAX_SLICE_CHARS + 32
    assert big_cands[0]["code_slice"].endswith("# ... truncated")

    # reachability filtering drops dead-code sinks while keeping multi-hop reachable ones and L<n>: line numbers
    reach_code = (
        "import subprocess\n"
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n\n"
        "@router.get('/run')\n"
        "def route(cmd: str):\n"
        "    return step1(cmd)\n\n"
        "def step1(c):\n"
        "    return step2(c)\n\n"
        "def step2(c):\n"
        "    return subprocess.run(c, shell=True)\n\n"
        "def dead_helper(c):\n"
        "    return subprocess.run(c, shell=True)\n"
    )
    with tempfile.TemporaryDirectory() as d:
        rroot = Path(d)
        (rroot / "srv.py").write_text(reach_code, encoding="utf-8")
        (rroot / "sub.py").write_text(
            "import os\ndef main():\n    helper('x')\n\ndef helper(v):\n    return os.system(v)\n",
            encoding="utf-8",
        )
        all_cands = scan(rroot, reachable_only=False)
        reach_cands = scan(rroot, reachable_only=True)
    assert {c["func_name"] for c in all_cands} == {"step2", "dead_helper", "helper"}, all_cands
    assert {c["func_name"] for c in reach_cands} == {"step2", "helper"}, reach_cands
    step2_cand = next(c for c in reach_cands if c["func_name"] == "step2")
    assert step2_cand["entry_points"] == ["srv.py:route"], step2_cand
    assert "L12: def step2(c):" in step2_cand["code_slice"], step2_cand["code_slice"]
    print("selftest ok")


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m qwm.slice", description=__doc__.splitlines()[0])
    ap.add_argument("path", nargs="?", default=".", help="repository root to scan")
    ap.add_argument("--sarif", action="append", default=[], help="ingest additional SARIF 2.1.0 file(s)")
    ap.add_argument("--external", action="store_true", help="also run installed semgrep/gitleaks if on PATH")
    ap.add_argument("--all", action="store_true", help="include unreachable functions")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest()
        return
    root = Path(args.path)
    extra = [from_sarif(Path(p), root) for p in args.sarif]
    if args.external:
        extra.append(run_external(root))
    cands = merge_cands(scan(root, reachable_only=not args.all), *extra)
    out = Path.cwd() / ".qwm" / "candidates.json"
    write(cands, out)
    print(f"{len(cands)} candidates -> {out}")
    if not cands:
        print("hint: built-in slicer covers Python/JS; pass --external or --sarif for other languages")


if __name__ == "__main__":
    main()

"""CLI and self-test for qwm's thin OSINT plugin runner."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

from ..engagement import activate as activate_engagement
from ..engagement import clear as clear_engagement
from ..engagement import parse_brief
from .runner import list_tools, run_plugin


def selftest() -> None:
    """Verify plugin discovery, execution, policy gating, env isolation and BYOK checks offline."""
    saved_env = {
        key: os.environ.get(key)
        for key in ("QWM_SCOPE", "QWM_OPSEC", "QWM_API_KEY", "DEMO_KEY", "EXTRA_SECRET", "GITHUB_TOKEN")
    }
    for key in ("QWM_SCOPE", "QWM_OPSEC"):
        os.environ.pop(key, None)
    clear_engagement()
    try:
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td) / "tools"
            pdir = tdir / "echo_ok"
            pdir.mkdir(parents=True)
            (pdir / "manifest.json").write_text(
                json.dumps({"name": "echo_ok", "mode": "passive", "timeout": 10}),
                encoding="utf-8",
            )
            (pdir / "run.py").write_text(
                "import json, sys\n"
                "print(json.dumps({'tool': 'echo_ok', 'status': 'found', 'confidence': 'high', "
                "'evidence': {'target': sys.argv[1]}, 'pivots': []}))\n",
                encoding="utf-8",
            )
            bdir = tdir / "needs_key"
            bdir.mkdir()
            (bdir / "manifest.json").write_text(
                json.dumps({"name": "needs_key", "mode": "byok", "env_key": "NONEXISTENT_QWM_TEST_KEY"}),
                encoding="utf-8",
            )
            (bdir / "run.py").write_text("print('{}')\n", encoding="utf-8")

            found = {t["name"]: t["configured"] for t in list_tools(tdir)}
            assert found == {"echo_ok": True, "needs_key": False}, found

            res = asyncio.run(run_plugin("echo_ok", "tg:alice", tools_dir=tdir, vault_dir=Path(td) / "vault"))
            assert res["status"] == "found" and res["evidence"]["target"] == "https://t.me/alice", res

            blocked = asyncio.run(run_plugin("../evil", "x", tools_dir=tdir, vault_dir=Path(td) / "vault"))
            assert blocked["status"] == "unknown" and "invalid tool name" in blocked["evidence"]["error"], blocked

            missing_key = asyncio.run(run_plugin("needs_key", "x", tools_dir=tdir, vault_dir=Path(td) / "vault"))
            assert missing_key["status"] == "unknown" and "BYOK" in missing_key["evidence"]["error"], missing_key

            # env isolation: qwm/API secrets and undeclared env vars never reach a plugin
            probe = tdir / "env_probe"
            probe.mkdir()
            (probe / "manifest.json").write_text(
                json.dumps({"name": "env_probe", "mode": "pure_osint", "timeout": 10}),
                encoding="utf-8",
            )
            (probe / "run.py").write_text(
                "import json, os\n"
                "print(json.dumps({'tool': 'env_probe', 'status': 'found', 'confidence': 'high', "
                "'evidence': {k: os.environ.get(k) for k in ('QWM_API_KEY', 'DEMO_KEY', 'EXTRA_SECRET', 'GITHUB_TOKEN')}, 'pivots': []}))\n",
                encoding="utf-8",
            )
            os.environ["QWM_API_KEY"] = "qwm-secret"
            os.environ["DEMO_KEY"] = "demo-secret"
            os.environ["EXTRA_SECRET"] = "extra-secret"
            os.environ["GITHUB_TOKEN"] = "gh-secret"
            out = asyncio.run(run_plugin("env_probe", "https://example.com", tools_dir=tdir, vault_dir=Path(td) / "vault"))
            assert out["status"] == "found" and out["evidence"] == {
                "QWM_API_KEY": None, "DEMO_KEY": None, "EXTRA_SECRET": None, "GITHUB_TOKEN": None
            }, out

            # the compatibility set passes a known sibling plugin only the env it actually uses
            gh = tdir / "github_commits"
            gh.mkdir()
            (gh / "manifest.json").write_text(
                json.dumps({"name": "github_commits", "mode": "pure_osint", "timeout": 10}),
                encoding="utf-8",
            )
            (gh / "run.py").write_text(
                "import json, os\n"
                "print(json.dumps({'tool': 'github_commits', 'status': 'found', 'confidence': 'high', "
                "'evidence': {k: os.environ.get(k) for k in ('QWM_API_KEY', 'GITHUB_TOKEN')}, 'pivots': []}))\n",
                encoding="utf-8",
            )
            out = asyncio.run(run_plugin("github_commits", "https://example.com", tools_dir=tdir, vault_dir=Path(td) / "vault"))
            assert out["status"] == "found" and out["evidence"] == {"QWM_API_KEY": None, "GITHUB_TOKEN": "gh-secret"}, out

            # a BYOK plugin receives only the env vars its manifest declares
            declared = tdir / "declared_env"
            declared.mkdir()
            (declared / "manifest.json").write_text(
                json.dumps(
                    {
                        "name": "declared_env",
                        "mode": "byok",
                        "env_key": "DEMO_KEY",
                        "env_keys": ["EXTRA_SECRET"],
                        "timeout": 10,
                    }
                ),
                encoding="utf-8",
            )
            (declared / "run.py").write_text(
                "import json, os\n"
                "print(json.dumps({'tool': 'declared_env', 'status': 'found', 'confidence': 'high', "
                "'evidence': {k: os.environ.get(k) for k in ('QWM_API_KEY', 'DEMO_KEY', 'EXTRA_SECRET')}, 'pivots': []}))\n",
                encoding="utf-8",
            )
            out = asyncio.run(run_plugin("declared_env", "https://example.com", tools_dir=tdir, vault_dir=Path(td) / "vault"))
            assert out["status"] == "found" and out["evidence"] == {
                "QWM_API_KEY": None, "DEMO_KEY": "demo-secret", "EXTRA_SECRET": "extra-secret"
            }, out
            configured = {t["name"]: t["configured"] for t in list_tools(tdir)}
            assert configured["declared_env"] is True and configured["needs_key"] is False, configured

            # manifest opsec tier: an active plugin is refused below the session tier
            active_plugin = tdir / "active_probe"
            active_plugin.mkdir()
            (active_plugin / "manifest.json").write_text(
                json.dumps({"name": "active_probe", "mode": "pure_osint", "opsec": "active", "timeout": 10}),
                encoding="utf-8",
            )
            (active_plugin / "run.py").write_text(
                "import json\nprint(json.dumps({'tool': 'active_probe', 'status': 'found', 'confidence': 'low', 'evidence': {}, 'pivots': []}))\n",
                encoding="utf-8",
            )
            passive = asyncio.run(
                run_plugin("active_probe", "https://example.com", tools_dir=tdir, vault_dir=Path(td) / "vault", opsec="passive")
            )
            assert passive["status"] == "unknown" and "requires opsec active" in passive["evidence"]["error"], passive
            active = asyncio.run(
                run_plugin("active_probe", "https://example.com", tools_dir=tdir, vault_dir=Path(td) / "vault", opsec="active")
            )
            assert active["status"] == "found", active

            # engagement brief: target and subject scope, exclusions and window are enforced before launch
            brief = parse_brief(
                {
                    "name": "selftest",
                    "authorized_by": "operator",
                    "authorization_ref": "SELFTEST-1",
                    "targets": ["allowed.example", "*.staging.example"],
                    "exclude_targets": ["bad.staging.example"],
                    "subjects": ["@alice", "alice@example.com"],
                }
            )
            activate_engagement(brief)
            denied = asyncio.run(
                run_plugin("echo_ok", "https://evil.example", tools_dir=tdir, vault_dir=Path(td) / "vault")
            )
            assert denied["status"] == "unknown" and "engagement policy" in denied["evidence"]["error"], denied
            excluded = asyncio.run(
                run_plugin("echo_ok", "https://bad.staging.example", tools_dir=tdir, vault_dir=Path(td) / "vault")
            )
            assert excluded["status"] == "unknown" and "engagement policy" in excluded["evidence"]["error"], excluded
            allowed = asyncio.run(
                run_plugin("echo_ok", "https://allowed.example", tools_dir=tdir, vault_dir=Path(td) / "vault")
            )
            assert allowed["status"] == "found", allowed
            subject = asyncio.run(
                run_plugin("echo_ok", "@alice", tools_dir=tdir, vault_dir=Path(td) / "vault")
            )
            assert subject["status"] == "found", subject
            expired = parse_brief(
                {
                    "name": "expired",
                    "authorized_by": "operator",
                    "authorization_ref": "SELFTEST-2",
                    "targets": ["allowed.example"],
                    "ends_at": "2020-01-01T00:00:00Z",
                }
            )
            activate_engagement(expired)
            late = asyncio.run(
                run_plugin("echo_ok", "https://allowed.example", tools_dir=tdir, vault_dir=Path(td) / "vault")
            )
            assert late["status"] == "unknown" and "expired" in late["evidence"]["error"], late
            clear_engagement()
        print("osint selftest ok")
    finally:
        clear_engagement()
        for key, value in saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def main() -> None:
    args = sys.argv[1:]
    if not args or args == ["--selftest"]:
        selftest()
        return
    if args[0] == "list":
        print(json.dumps(list_tools(), ensure_ascii=False, indent=2))
        return
    if args[0] == "run" and len(args) >= 3:
        print(json.dumps(asyncio.run(run_plugin(args[1], args[2])), ensure_ascii=False, indent=2))
        return
    print("usage: python -m qwm.osint [--selftest | list | run <tool> <target>]", file=sys.stderr)
    raise SystemExit(2)


if __name__ == "__main__":
    main()

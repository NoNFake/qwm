"""CLI and self-test for qwm's thin OSINT plugin runner."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path

from .runner import list_tools, run_plugin


def selftest() -> None:
    """Verify plugin discovery, execution, path traversal block, and BYOK gating offline."""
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
    print("osint selftest ok")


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

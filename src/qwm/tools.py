import asyncio, json, os, subprocess, time
from pathlib import Path

MAX_FILE = 15_000
MAX_OUT  = 8_000
TIMEOUT  = int(os.getenv("QWM_BASH_TIMEOUT", "300"))


SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a file (optional 1-based line offset and line limit)",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "offset": {"type": "integer"},
                    "limit": {"type": "integer"},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": "Write a whole file",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "bash",
            "description": "Run a shell command in the workspace",
            "parameters": {
                "type": "object",
                "properties": {"cmd": {"type": "string"}},
                "required": ["cmd"],
            },
        },
    },
]


def safe(path: str) -> Path:
    root =Path.cwd().resolve()
    p = (root / path).resolve()

    if not p.is_relative_to(root):
        raise ValueError(f"outside workspace: {path}")
    return p

def _audit(tool: str, args: dict, outcome: str) -> None:
    p = Path.cwd() / ".qwm" / "audit.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    rec = {"ts": int(time.time()), "tool": tool, "args": args, "out": outcome[:500]}
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


async def run(
    name: str,
    args: dict,
    confirm
) -> str:
    try:
        if name == "read_file":
            text = safe(args["path"]).read_text(encoding="utf-8")
            offset = max(1, int(args.get("offset") or 1))
            limit = args.get("limit")
            if offset > 1 or limit is not None:
                lines = text.splitlines(keepends=True)
                end = offset - 1 + int(limit) if limit is not None else None
                text = "".join(lines[offset - 1 : end])
            if len(text) > MAX_FILE:
                return text[:MAX_FILE] + f"\n[truncated at {MAX_FILE} chars]"
            return text

        if name == "write_file":
            path = safe(args["path"])
            if not await confirm(f"write {path.name}?"):
                _audit(name, {"path": args["path"]}, "denied")
                return "denied by user"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(args["content"], encoding="utf-8")
            res = f"written {len(args['content'])} chars"
            _audit(name, {"path": args["path"]}, res)
            return res

        if name == "bash":
            cmd = (args.get("cmd") or args.get("command") or "").strip()
            if not cmd:
                return "error: missing 'cmd'"
            if not await confirm(f"run: {cmd}?"):
                _audit(name, {"cmd": cmd}, "denied")
                return "denied by user"
            proc = await asyncio.create_subprocess_shell(
                cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
            )
            chunks: list[str] = []
            async def _read() -> None:
                assert proc.stdout is not None
                while line := await proc.stdout.readline():
                    s = line.decode(errors="replace")
                    print(f"\033[2m{s}\033[0m", end="", flush=True)
                    chunks.append(s)
            try:
                await asyncio.wait_for(_read(), timeout=TIMEOUT)
                rc = await proc.wait()
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                res = f"timeout after {TIMEOUT}s\n{''.join(chunks)[:MAX_OUT]}"
            else:
                res = f"exit {rc}\n{''.join(chunks)[:MAX_OUT]}"
            _audit(name, {"cmd": cmd}, res)
            return res

        return f"unknown tool: {name}"
    except (OSError, KeyError, ValueError, TypeError, subprocess.SubprocessError) as e:
        return f"error: {e}"
import asyncio, contextlib, json, os, signal, subprocess, time
from collections import deque
from pathlib import Path

MAX_FILE = 15_000
MAX_OUT  = 8_000
MAX_TAIL = 2_000
MAX_PRINT = 20_000
HEAD_OUT = MAX_OUT - MAX_TAIL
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


def _kill_group(proc: asyncio.subprocess.Process) -> None:
    """Kill the command and its children: start_new_session makes pgid == pid."""
    if proc.returncode is not None:
        return
    try:
        if hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except OSError:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()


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
            cmd = args.get("cmd") or args.get("command") or ""
            if not isinstance(cmd, str) or not cmd.strip():
                return "error: missing 'cmd'"
            cmd = cmd.strip()
            if not await confirm(f"run: {cmd}?"):
                _audit(name, {"cmd": cmd}, "denied")
                return "denied by user"
            proc = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                start_new_session=True,
            )
            head: list[str] = []
            tail: deque[str] = deque()
            head_len = tail_len = total = printed = 0
            print_stopped = False

            def body() -> str:
                if total <= head_len:
                    return "".join(head)
                tail_s = "".join(tail)
                gap = total - head_len - tail_len
                if gap <= 0:
                    return "".join(head) + tail_s[max(0, -gap):]
                return "".join(head) + f"\n[... {gap} chars omitted ...]\n" + tail_s

            async def _read() -> None:
                nonlocal head_len, tail_len, total, printed, print_stopped
                assert proc.stdout is not None
                while data := await proc.stdout.read(65536):
                    s = data.decode(errors="replace")
                    total += len(s)
                    room = HEAD_OUT - head_len
                    if room > 0:
                        piece = s[:room]
                        head.append(piece)
                        head_len += len(piece)
                    tail.append(s)
                    tail_len += len(s)
                    while tail_len > MAX_TAIL and tail:
                        first = tail[0]
                        excess = tail_len - MAX_TAIL
                        if len(first) <= excess:
                            tail.popleft()
                            tail_len -= len(first)
                        else:
                            tail[0] = first[excess:]
                            tail_len -= excess
                    if not print_stopped:
                        piece = s[: MAX_PRINT - printed]
                        print(f"\033[2m{piece}\033[0m", end="", flush=True)
                        printed += len(piece)
                        if printed >= MAX_PRINT:
                            print_stopped = True
                            print(f"\n\033[2m[... output truncated at {MAX_PRINT} chars ...]\033[0m", flush=True)

            timed_out = False
            try:
                await asyncio.wait_for(_read(), timeout=TIMEOUT)
                await asyncio.wait_for(proc.wait(), timeout=5)
            except asyncio.TimeoutError:
                timed_out = True
            except asyncio.CancelledError:
                _kill_group(proc)
                with contextlib.suppress(asyncio.CancelledError, asyncio.TimeoutError):
                    await asyncio.wait_for(proc.wait(), timeout=2)
                raise
            if timed_out:
                _kill_group(proc)
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(proc.wait(), timeout=2)
                res = f"timeout after {TIMEOUT}s\n{body()}"
            else:
                res = f"exit {proc.returncode}\n{body()}"
            _audit(name, {"cmd": cmd}, res)
            return res

        return f"unknown tool: {name}"
    except (OSError, KeyError, ValueError, TypeError, subprocess.SubprocessError) as e:
        return f"error: {e}"
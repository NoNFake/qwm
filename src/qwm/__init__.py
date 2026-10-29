"""qwm - минимальный кодовый агент: чат + 3 инструмента."""

import argparse
import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import aiohttp

BASE_URL = os.getenv("QWM_BASE_URL", "http://127.0.0.1:8001/v1").rstrip("/")
API_KEY = os.getenv("QWM_API_KEY", "local")
MODEL = os.getenv("QWM_MODEL", "qwen-3.5")

SYSTEM = (
    "Ты qwm, кодовый агент в терминале. Отвечай коротко, без emoji и воды. "
    "Для работы с файлами и командами используй инструменты, не выдумывай вывод."
)

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Прочитать файл",
            "parameters": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": "Записать файл целиком",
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
            "description": "Выполнить shell-команду в текущей директории",
            "parameters": {
                "type": "object",
                "properties": {"cmd": {"type": "string"}},
                "required": ["cmd"],
            },
        },
    },
]

MAX_FILE = 20_000
MAX_OUT = 8_000


def feed(chunk: dict, text: list[str], calls: dict) -> None:
    """Сложить один SSE-чанк в текст и tool_calls."""
    for choice in chunk.get("choices") or []:
        delta = choice.get("delta") or {}
        if piece := delta.get("content"):
            text.append(piece)
            print(piece, end="", flush=True)
        for tc in delta.get("tool_calls") or []:
            slot = calls.setdefault(
                tc.get("index", 0),
                {"id": "", "type": "function", "function": {"name": "", "arguments": ""}},
            )
            if tc.get("id"):
                slot["id"] = tc["id"]
            fn = tc.get("function") or {}
            if fn.get("name"):
                slot["function"]["name"] = fn["name"]
            if fn.get("arguments"):
                slot["function"]["arguments"] += fn["arguments"]


async def stream(session: aiohttp.ClientSession, messages: list[dict], model: str):
    payload = {"model": model, "messages": messages, "tools": TOOLS, "stream": True}
    text: list[str] = []
    calls: dict = {}
    headers = {"Authorization": f"Bearer {API_KEY}"}
    async with session.post(
        f"{BASE_URL}/chat/completions", json=payload, headers=headers
    ) as resp:
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status}: {(await resp.text())[:400]}")
        async for raw in resp.content:
            line = raw.decode(errors="replace").strip()
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]":
                break
            try:
                feed(json.loads(data), text, calls)
            except json.JSONDecodeError:
                continue
    return "".join(text), [calls[i] for i in sorted(calls)]


def ask(question: str) -> bool:
    return asyncio.to_thread(input, f"{question} [y/N] ")


async def run_tool(name: str, args: dict) -> str:
    if name == "read_file":
        try:
            return Path(args["path"]).read_text()[:MAX_FILE]
        except OSError as e:
            return f"error: {e}"

    if name == "write_file":
        if (await ask(f"записать {args['path']}?")).strip().lower() != "y":
            return "denied by user"
        path = Path(args["path"])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(args["content"])
        return f"written {len(args['content'])} chars"

    if name == "bash":
        if (await ask(f"выполнить: {args['cmd']}?")).strip().lower() != "y":
            return "denied by user"
        p = subprocess.run(
            args["cmd"], shell=True, capture_output=True, text=True, timeout=120
        )
        out = (p.stdout + p.stderr)[:MAX_OUT]
        return f"exit {p.returncode}\n{out}"

    return f"unknown tool {name}"


async def chat(model: str) -> None:
    messages = [{"role": "system", "content": SYSTEM}]
    print(f"qwm → {BASE_URL} · {model} · /exit /clear /model <name>")
    async with aiohttp.ClientSession() as session:
        while True:
            try:
                line = (await asyncio.to_thread(input, "\n› ")).strip()
            except (EOFError, KeyboardInterrupt):
                return
            if not line:
                continue
            if line == "/exit":
                return
            if line == "/clear":
                messages = messages[:1]
                print("cleared")
                continue
            if line.startswith("/model "):
                model = line[7:].strip()
                print(f"model: {model}")
                continue

            messages.append({"role": "user", "content": line})
            for _ in range(8):
                content, calls = await stream(session, messages, model)
                if content:
                    print()
                if not calls:
                    messages.append({"role": "assistant", "content": content})
                    break
                messages.append(
                    {"role": "assistant", "content": content or None, "tool_calls": calls}
                )
                for call in calls:
                    try:
                        args = json.loads(call["function"]["arguments"] or "{}")
                    except json.JSONDecodeError:
                        result = "error: invalid JSON arguments"
                    else:
                        result = await run_tool(call["function"]["name"], args)
                    messages.append(
                        {"role": "tool", "tool_call_id": call["id"], "content": result}
                    )
            else:
                print("\n[stop: 8 tool rounds]")


def selftest() -> None:
    text: list[str] = []
    calls: dict = {}
    feed({"choices": [{"delta": {"content": "hel"}}]}, text, calls)
    feed({"choices": [{"delta": {"content": "lo"}}]}, text, calls)
    feed(
        {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "c1",
                                "function": {"name": "bash", "arguments": '{"cmd":'},
                            }
                        ]
                    }
                }
            ]
        },
        text,
        calls,
    )
    feed(
        {
            "choices": [
                {"delta": {"tool_calls": [{"index": 0, "function": {"arguments": '"ls"}'}}]}}
            ]
        },
        text,
        calls,
    )
    assert "".join(text) == "hello", text
    assert calls[0]["function"]["arguments"] == '{"cmd":"ls"}', calls
    assert json.loads(calls[0]["function"]["arguments"]) == {"cmd": "ls"}
    print("\nselftest ok")


def main() -> None:
    ap = argparse.ArgumentParser(prog="qwm")
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest()
        return
    try:
        asyncio.run(chat(args.model))
    except aiohttp.ClientConnectorError:
        sys.exit(f"нет соединения с {BASE_URL} — подними llama-server или задай QWM_BASE_URL")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

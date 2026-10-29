import aiohttp 
import asyncio
import os, json
import uuid
import time 
from pathlib import Path

BASE  = os.getenv("QWM_BASE_URL", "https://opencode.ai/inference/go/openai/v1")
KEY   = os.environ["QWM_API_KEY"]
MODEL = os.getenv("QWM_MODEL", "deepseek-v4.1-flash")

DEFAULT = "Ты qwm, кодовый агент. Отвечай коротко, без emoji."
PROMPT = Path(__file__).resolve().parents[1] / "prompt" / "system"
SYSTEM = PROMPT.read_text(encoding="utf-8").strip() if PROMPT.exists() else DEFAULT




async def ask(session, messages, sid) -> str:
    t0, ttft = time.monotonic(), None
    text, think, usage = [], [], None
    answering = False

    payload = {
        "model": MODEL,
        "messages": [{"role": "system", "content": SYSTEM}, *messages] if SYSTEM else messages,
        "max_tokens": 1024,
        "stream": True,
        "stream_options": {"include_usage": True},
    }

    async with  session.post(
        f"{BASE}/chat/completions",
        headers={
            "Authorization": f"Bearer {KEY}",
            "User-Agent": "qwm/0.1",
            "x-opencode-session": sid,
            },
        # json={"model": MODEL,
        #     "messages": [{"role": "user", "content": text}]},


        json = payload,
        timeout = aiohttp.ClientTimeout(total=120)
    ) as r:
        # if r.status != 200:
        #     raise RuntimeError(f"{r.status}: {(await r.text())[:300]}")
        # print("*: ", await r.json())
        # if data["error"]:
        if r.status >= 400:
            # print(f"{data.get("code")}")
            # e = data["error"]
            body = await r.text()
            try:
                
                e = json.loads(body)["error"]
                return f"* {r.status} {e.get('code') or e.get('type') or ''}: {e.get('message')}"
            except (ValueError, KeyError):
                return f"* {r.status}: {body[:300]}"

        async for raw in r.content:
            line = raw.decode().strip()
            if not line.startswith("data:"):
                continue

            data = line[5:].strip()
            if data == "[DONE]":
                break

            chunk = json.loads(data)
            if chunk.get("usage"):
                usage = chunk["usage"]
            for c in chunk.get("choices") or []:
                d = c.get("delta") or {}
                if t := d.get("reasoning_content"):
                    ttft = ttft or time.monotonic() - t0
                    think.append(t)
                    print(f"\033[2m{t}\033[0m", end="", flush=True)
                if t := d.get("content"):
                    ttft = ttft or time.monotonic() - t0
                    if think and not answering:
                        print("\n", end="", flush=True)
                        answering = True
                    text.append(t)
                    print(t, end="", flush=True)


        el  = time.monotonic() - t0
        u = usage or {}
        o = u.get("opencode", {})
        out = u.get("completion_tokens", 0)

        gen = el - (ttft or 0)
        speed = out / gen if gen > 0 else 0
        print(f"\n\033[2m{el:.1f}s · {out} out ({u.get('completion_tokens_details',{}).get('reasoning_tokens',0)} reasoning)"
          f" · {u.get('prompt_tokens',0)} in · cache {u.get('prompt_tokens_details',{}).get('cached_tokens',0)}"
          f" · {speed:.0f} tok/s · ttft {ttft or 0:.1f}s"
          f" · ${o.get('allowance',0):.6f} (${o.get('list_cost',0):.6f}) · {o.get('billing_source','?')}\033[0m")
    return "".join(text)

        # data = await r.json()
        # print(data)
        
        # ans = data["choices"][0]["message"]["content"]
        # model = 
        # r = f"{}"
        # return data["choices"][0]["message"]["content"]

async def main():
    sid = uuid.uuid4().hex
    messages = []
    async with aiohttp.ClientSession() as session:
        while True:
            try:
                t = input("> ")
            except (EOFError, KeyboardInterrupt):
                print()
                return
            if not t:
                continue
            messages.append({"role": "user", "content": t})
            reply = await ask(session, messages, sid)
            messages.append({"role": "assistant", "content": reply})

asyncio.run(main())
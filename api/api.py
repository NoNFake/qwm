import aiohttp
import asyncio


MAIN_URL = "https://opencode.ai/inference"





async def t():
    async with aiohttp.ClientSession() as s:
        async with s.get(MAIN_URL + "/api/config") as r:
            print("* status: ", r.status)
            print("* text:", r.json)
            data = await r.json()
            print("* data: ", data)


asyncio.run(t())
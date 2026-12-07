import asyncio, contextlib, json, os, re, time
from dataclasses import dataclass
from pathlib import Path
import aiohttp



BASE   = os.getenv("QWM_BASE_URL", "https://opencode.ai/inference/go/openai/v1")
MODEL  = os.getenv("QWM_MODEL", "deepseek-v4.1-flash")
EFFORT = os.getenv("QWM_EFFORT", "").strip()


@dataclass
class Reply:
    text: str
    calls: list
    usage: dict
    elapsed: float
    ttft: float
    model: str = ""
    effort: str = ""



    def line(self, session_cost: float = 0.0, ctx_limit: int = 0) -> str:
        u = self.usage or {}
        o = u.get("opencode", {})
        inp = u.get("prompt_tokens", 0)
        out = u.get("completion_tokens", 0)
        gen = self.elapsed - self.ttft
        speed = out / gen if gen > 0 else 0

        think = u.get("completion_tokens_details", {}).get("reasoning_tokens", 0)
        cache = u.get("prompt_tokens_details", {}).get("cached_tokens", 0)
        lim = ctx_limit or int(os.getenv("QWM_CONTEXT_LIMIT", "0"))
        ctx = f"ctx {inp}/{lim} ({inp * 100 // lim}%)" if lim > 0 else f"ctx {inp}"
        cost = o.get("allowance", 0)
        sum_s = f" (sum ${session_cost:.4f})" if session_cost > 0 else ""
        tag = f"{self.model} ({self.effort})" if self.effort else self.model

        return (
            f"{tag} · {self.elapsed:.1f}s · {out} out ({think} reasoning)"
            f" · {ctx} · cache {cache}"
            f" · {speed:.0f} tok/s · ttft {self.ttft:.1f}s"
            f" · ${cost:.6f} (${o.get('list_cost', 0):.6f}){sum_s}"
            f" · {o.get('billing_source', '?')}"
        )


def _print(text: str, dim: bool = False) -> None:
    print(f"\033[2m{text}\033[0m" if dim else text, end="", flush=True)


async def _spin(t0: float) -> None:
    while True:
        print(f"\r\033[2mthinking {int(time.monotonic() - t0)}s\033[0m", end="", flush=True)
        await asyncio.sleep(0.5)


def feed(chunk: dict, text: list, think: list, calls: dict, emit=_print) -> None:
    for choice in chunk.get("choices") or []:
        delta = choice.get("delta") or {}
        if piece := delta.get("reasoning_content"):
            think.append(piece)
            emit(piece, True)
        if piece := delta.get("content"):
            if not text and think:
                emit("\n")
            text.append(piece)
            emit(piece)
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

async def stream(
        session,
        messages,
        *,
        tools=None,
        sid,
        model=None,
        effort=None,
        temp=None,
        emit=_print
) -> Reply:
    key = os.environ["QWM_API_KEY"]
    payload = {
        "model": model or MODEL,
        "messages": messages,
        "max_tokens": int(os.getenv("QWM_MAX_TOKENS", "4096")),
        "stream": True,
        "stream_options": {"include_usage": True},
    }

    if eff := (effort if effort is not None else EFFORT):
        if eff != "off":
            payload["reasoning_effort"] = eff

    if (t := os.getenv("QWM_TEMP") if temp is None else temp) not in (None, ""):
        payload["temperature"] = float(t)

    if tools:
        payload["tools"] = tools

    headers = {
        "Authorization": f"Bearer {key}",
        "User-Agent": "qwm",
        "x-opencode-session": sid,
    }


    t0 = time.monotonic()
    attempts = 0
    spin = asyncio.create_task(_spin(t0)) if emit is _print else None
    spin_done = False

    def stop_spin() -> None:
        nonlocal spin_done
        if spin and not spin_done:
            spin_done = True
            spin.cancel()
            print("\r\033[K", end="", flush=True)

    try:
        while True:
            ttft = 0.0
            text, think, calls, usage = [], [], {}, None
            try:
                async with session.post(
                    f"{BASE}/chat/completions",
                    json=payload,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=120),
                ) as r:
                    if r.status >= 400:
                        stop_spin()
                        body = await r.text()
                        try:
                            e = json.loads(body)["error"]
                            msg = f"{r.status} {e.get('code') or e.get('type') or ''}: {e.get('message')}"
                        except (ValueError, KeyError):
                            msg = f"{r.status}: {body[:300]}"
                        raise RuntimeError(msg)



                    async for raw in r.content:
                        line = raw.decode(errors="replace").strip()
                        if not line.startswith("data:"):
                            continue
                        data = line[5:].strip()
                        if data == "[DONE]":
                            break
                        chunk = json.loads(data)
                        if chunk.get("usage"):
                            usage = chunk["usage"]
                        if ttft == 0.0 and (chunk.get("choices") or [{}])[0].get("delta"):
                            ttft = time.monotonic() - t0
                            stop_spin()
                        feed(chunk, text, think, calls, emit)
                break
            except (aiohttp.ClientError, TimeoutError) as e:
                stop_spin()
                # a retry after partial output would print the text twice
                if ttft != 0.0 or attempts >= 2:
                    raise
                attempts += 1
                print(f"\033[2mnetwork error: {e}, retry {attempts}/2\033[0m")
                await asyncio.sleep(2)
    finally:
        if spin:
            stop_spin()
            with contextlib.suppress(asyncio.CancelledError):
                await spin

    return Reply(
        text="".join(text),
        calls=[calls[i] for i in sorted(calls)],
        usage=usage,
        elapsed=time.monotonic() - t0,
        ttft=ttft,
        model=payload["model"],
        effort=payload.get("reasoning_effort", ""),
    )


async def _cached_json(session, url: str, cache_name: str, headers: dict | None = None, ttl: int = 86400):
    cp = Path.cwd() / ".qwm" / cache_name
    if cp.is_file() and time.time() - cp.stat().st_mtime < ttl:
        try:
            return json.loads(cp.read_text(encoding="utf-8"))
        except ValueError:
            pass
    hdrs = {"User-Agent": "qwm", **(headers or {})}
    try:
        async with session.get(url, headers=hdrs, timeout=aiohttp.ClientTimeout(total=15)) as r:
            if r.status >= 400:
                return None
            data = await r.json(content_type=None)
    except (aiohttp.ClientError, TimeoutError, ValueError):
        return None
    cp.parent.mkdir(parents=True, exist_ok=True)
    cp.write_text(json.dumps(data), encoding="utf-8")
    return data


async def _fetch_aa_model(session, slug: str) -> tuple[str, float | None]:
    url = f"https://artificialanalysis.ai/models/{slug}"
    try:
        async with session.get(url, headers={"User-Agent": "Mozilla/5.0"}, timeout=aiohttp.ClientTimeout(total=10)) as r:
            if r.status >= 400:
                return slug, None
            html = (await r.text()).replace('\\"', '"')
    except (aiohttp.ClientError, TimeoutError):
        return slug, None
    m = re.search(rf'"id":"[0-9a-f-]+","slug":"{re.escape(slug)}".*?"intelligenceIndex":([0-9.]+|null)', html)
    return slug, float(m.group(1)) if m and m.group(1) != "null" else None


def _aa_cands(mid: str) -> list[str]:
    if "embedding" in mid or "decision" in mid:
        return []
    norm = re.sub(r"-(free|contributor|preview)$", "", mid).replace(".", "-")
    cands = [norm]
    if norm.startswith("hy"):
        cands.insert(0, f"tencent-{norm}")
    if norm == "qwen3-8-flash":
        cands.append("qwen3-8-flash-next")
    return cands


async def _aa_scores(session, ids: list[str]) -> dict[str, float]:
    if aa_key := os.getenv("AA_API_KEY", "").strip():
        aa = await _cached_json(
            session,
            "https://artificialanalysis.ai/api/v2/language/models",
            "cache_aa.json",
            headers={"x-api-key": aa_key},
        )
        items = (aa or {}).get("data", []) if isinstance(aa, dict) else (aa or [])
        if items:
            return {
                x["slug"]: x["evaluations"]["artificial_analysis_intelligence_index"]
                for x in items
                if x.get("slug") and (x.get("evaluations") or {}).get("artificial_analysis_intelligence_index") is not None
            }

    cp = Path.cwd() / ".qwm" / "cache_aa_web.json"
    if cp.is_file() and time.time() - cp.stat().st_mtime < 86400:
        try:
            return json.loads(cp.read_text(encoding="utf-8"))
        except ValueError:
            pass

    scores: dict[str, float] = {}
    url = "https://artificialanalysis.ai/evaluations/artificial-analysis-intelligence-index"
    try:
        async with session.get(url, headers={"User-Agent": "Mozilla/5.0"}, timeout=aiohttp.ClientTimeout(total=15)) as r:
            if r.status < 400:
                html = (await r.text()).replace('\\"', '"')
                pairs = re.findall(r'"id":"[0-9a-f-]+","slug":"([^"]+)".*?"intelligenceIndex":([0-9.]+|null)', html)
                scores = {s: float(v) for s, v in pairs if v != "null"}
    except (aiohttp.ClientError, TimeoutError):
        pass

    missing = [c for mid in ids if _match_aa(mid, scores) is None for c in _aa_cands(mid)]
    if missing:
        res = await asyncio.gather(*(_fetch_aa_model(session, s) for s in dict.fromkeys(missing)))
        for s, val in res:
            if val is not None:
                scores[s] = val

    if scores:
        cp.parent.mkdir(parents=True, exist_ok=True)
        cp.write_text(json.dumps(scores), encoding="utf-8")
    return scores


def _match_aa(mid: str, scores: dict[str, float]) -> float | None:
    for cand in _aa_cands(mid):
        if cand in scores:
            return scores[cand]
        if hit := next((v for k, v in scores.items() if re.match(rf"^{re.escape(cand)}-\d+$", k)), None):
            return hit
    return None


async def list_models(session) -> list[dict]:
    key = os.getenv("QWM_API_KEY", "")
    ids: list[str] = []
    try:
        async with session.get(
            f"{BASE}/models",
            headers={"Authorization": f"Bearer {key}", "User-Agent": "qwm"},
            timeout=aiohttp.ClientTimeout(total=10),
        ) as r:
            if r.status < 400:
                raw = await r.json(content_type=None)
                ids = [m["id"] for m in raw.get("data", []) if "id" in m]
    except (aiohttp.ClientError, TimeoutError, ValueError):
        pass

    md = await _cached_json(session, "https://models.dev/api.json", "cache_models.json") or {}
    meta: dict[str, dict] = {}
    for prov in ("opencode-go", "opencode"):
        for mid, info in (md.get(prov, {}).get("models") or {}).items():
            meta.setdefault(mid, info)
    if not ids:
        ids = sorted(meta)

    scores = await _aa_scores(session, ids)

    out: list[dict] = []
    for mid in ids:
        info = meta.get(mid, {})
        cost = info.get("cost") or {}
        lim = info.get("limit") or {}
        out.append({
            "id": mid,
            "in": cost.get("input"),
            "out": cost.get("output"),
            "ctx": lim.get("context") or 0,
            "aa": _match_aa(mid, scores),
            "efforts": next((o.get("values") for o in (info.get("reasoning_options") or []) if o.get("type") == "effort"), []),
        })
    out.sort(key=lambda m: (m["aa"] is None, -(m["aa"] or 0), m["id"]))
    return out
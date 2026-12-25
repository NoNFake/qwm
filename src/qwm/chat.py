import asyncio, contextlib, json, os, re, shutil, sys, time
from dataclasses import dataclass
from pathlib import Path
import aiohttp



DEFAULT_BASE = "https://opencode.ai/inference/go/openai/v1"
BASE   = os.getenv("QWM_BASE_URL", DEFAULT_BASE)
MODEL  = os.getenv("QWM_MODEL", "deepseek-v4.1-flash")


def _cache_dir() -> Path:
    """Metadata cache (models.dev, ratings, update check) is not project state: keep it out of .qwm."""
    base = Path(os.getenv("XDG_CACHE_HOME") or Path.home() / ".cache") / "qwm"
    try:
        base.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return base


def _effort(value: str) -> str:
    """Normalise an effort word; "" means provider default."""
    v = (value or "").strip().lower()
    return "" if v in ("", "off", "default", "none") else v


EFFORT = _effort(os.getenv("QWM_EFFORT", ""))


def _tok(n) -> str:
    """Compact token count: 999, 1.2k, 43.2k, 327k, 1.0M, 42.99M."""
    n = max(0, int(n or 0))
    if n < 1000:
        return str(n)
    if n < 1_000_000:
        return f"{n / 1000:.1f}k".replace(".0k", "k")
    v = f"{n / 1_000_000:.2f}".rstrip("0").rstrip(".")
    return (v if "." in v else v + ".0") + "M"


def _pct(used: int, lim: int) -> str:
    if not lim:
        return "—"
    p = used * 100 / lim
    return "<1" if 0 < p < 1 else f"{p:.0f}"


_MD_CACHE: tuple[tuple[str, int, int] | None, dict] = (None, {})


def _cached_md() -> dict:
    """models.dev JSON from the local cache, cached in memory until the file changes."""
    global _MD_CACHE
    cp = _cache_dir() / "cache_models.json"
    try:
        st = cp.stat()
    except OSError:
        return {}
    sig = (str(cp), st.st_mtime_ns, st.st_size)
    if _MD_CACHE[0] == sig:
        return _MD_CACHE[1]
    try:
        data = json.loads(cp.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    _MD_CACHE = (sig, data)
    return data


def _md_info(md: dict, mid: str) -> dict:
    """models.dev metadata for mid: opencode providers first, then matching/any other provider."""
    if not isinstance(md, dict) or not mid:
        return {}
    prov_hint, _, short = mid.partition("/")
    order: list[str] = ["opencode-go", "opencode"]
    if short and prov_hint not in order:
        order.append(prov_hint)
    else:
        short = mid
    for prov in order:
        models = (md.get(prov) or {}).get("models") or {}
        if isinstance(models, dict) and isinstance(info := models.get(mid) or models.get(short), dict):
            return info
    for prov, pdata in md.items():
        if prov in order or not isinstance(pdata, dict):
            continue
        models = pdata.get("models") or {}
        if isinstance(models, dict) and isinstance(info := models.get(mid) or models.get(short), dict):
            return info
    return {}


def _usage_cost(usage: dict | None, model: str = "") -> tuple[float, float, str]:
    """Return (allowance_cost, list_cost, billing_source); estimate from models.dev when opencode is absent."""
    u = usage or {}
    if o := u.get("opencode") or {}:
        return float(o.get("allowance") or 0), float(o.get("list_cost") or 0), str(o.get("billing_source") or "")
    if not u or not model:
        return 0.0, 0.0, ""
    cost = _md_info(_cached_md(), model).get("cost") or {}
    pin, pout = cost.get("input"), cost.get("output")
    if pin is None and pout is None:
        return 0.0, 0.0, ""
    inp = int(u.get("prompt_tokens") or 0)
    out = int(u.get("completion_tokens") or 0)
    cached = int((u.get("prompt_tokens_details") or {}).get("cached_tokens") or 0)
    pcache = cost.get("cache_read")
    if pcache is not None and cached > 0:
        uncached = max(0, inp - cached)
        est = (uncached * float(pin or 0) + cached * float(pcache) + out * float(pout or 0)) / 1_000_000
    else:
        est = (inp * float(pin or 0) + out * float(pout or 0)) / 1_000_000
    return est, est, "est"


@dataclass
class Reply:
    text: str
    calls: list
    usage: dict
    elapsed: float
    ttft: float
    model: str = ""
    effort: str = ""
    incomplete: str = ""



    def line(self, session_cost: float = 0.0, ctx_limit: int = 0, compact: bool = False) -> str:
        u = self.usage or {}
        inp = u.get("prompt_tokens", 0)
        out = u.get("completion_tokens", 0)
        gen = self.elapsed - self.ttft
        speed = out / gen if gen > 0 else 0
        think = u.get("completion_tokens_details", {}).get("reasoning_tokens", 0)
        lim = ctx_limit or int(os.getenv("QWM_CONTEXT_LIMIT", "0"))
        cost, _, _ = _usage_cost(self.usage, self.model)
        tag = "" if compact else (f"{self.model} ({self.effort})" if self.effort else self.model)

        parts = [p for p in (tag, f"{self.elapsed:.1f}s") if p]
        parts.append(f"{_tok(out)} out" + (f" ({_tok(think)}r)" if think else ""))
        if speed > 0:
            parts.append(f"{speed:.0f} t/s")
        if inp > 0:
            parts.append(f"ctx {_pct(inp, lim)}%" if (compact and lim > 0) else (f"ctx {_tok(inp)}/{_tok(lim)} ({_pct(inp, lim)}%)" if lim > 0 else f"ctx {_tok(inp)}"))
        if cost > 0:
            sum_s = f" (sum ${session_cost:.4f})" if session_cost > cost + 1e-6 else ""
            parts.append(f"${cost:.4f}{sum_s}")
        elif session_cost > 0:
            parts.append(f"sum ${session_cost:.4f}")
        return " · ".join(parts)


def _print(text: str, dim: bool = False) -> None:
    print(f"\033[2m{text}\033[0m" if dim else text, end="", flush=True)


def _text_width() -> int:
    """Prose wrap width in TTY columns (QWM_WIDTH, default 96; 0 = off or non-TTY)."""
    if not sys.stdout.isatty():
        return 0
    cap = _num_env("QWM_WIDTH", 96)
    if cap is None or cap <= 0:
        return 0
    return max(20, min(int(cap), shutil.get_terminal_size((96, 24)).columns))


class _Wrap:
    """Streaming word wrapper for prose; leaves indented code lines unwrapped."""

    def __init__(self, width: int, write):
        self.width, self.write = max(1, width), write
        self.col = 0
        self.space = self.word = self.lead = ""
        self.dim = self.code = False
        self.sol = True

    def _out(self, s: str) -> None:
        if s:
            if self.dim and self.col == 0:
                self.write("\033[2m  │ \033[0m")
                self.col += 4
            self.write(f"\033[2m{s}\033[0m" if self.dim else s)

    def _flush_lead(self) -> None:
        if self.lead:
            self._out(self.lead)
            self.col += len(self.lead.expandtabs(4))
            self.lead = ""
            self.sol = False

    def _flush_word(self) -> None:
        if not self.word:
            return
        need = (len(self.space) if self.col else 0) + len(self.word)
        if self.col and self.col + need > self.width:
            self.write("\n")
            self.col = 0
            self.space = ""
            self.sol = True
        elif self.col and self.space:
            self._out(self.space)
            self.col += len(self.space)
            self.space = ""
        else:
            self.space = ""
        self._out(self.word)
        self.col += len(self.word)
        self.word = ""

    def feed(self, text: str, dim: bool = False) -> None:
        if dim != self.dim:
            self._flush_lead()
            self._flush_word()
            self.dim = dim
        for ch in text:
            if ch == "\r":
                continue
            if ch == "\n":
                self._flush_lead()
                self._flush_word()
                self.space = ""
                self.write("\n")
                self.col = 0
                self.sol = True
                self.code = False
                continue
            if self.sol:
                if ch in (" ", "\t"):
                    self.lead += ch
                    if ch == "\t" or len(self.lead) >= 2:
                        self.code = True
                    continue
                self._flush_lead()
                self.sol = False
            if self.code:
                self._out(ch)
                self.col += 1
            elif ch in (" ", "\t"):
                self._flush_word()
                self.space += " "
            else:
                self.word += ch
                if len(self.word) >= self.width:
                    self._flush_word()

    def flush(self) -> None:
        self._flush_lead()
        self._flush_word()
        self.space = ""


def _wrap_text(text: str, width: int | None = None) -> str:
    w = _text_width() if width is None else width
    if w <= 0 or not text:
        return text
    out: list[str] = []
    wrap = _Wrap(w, out.append)
    wrap.feed(text)
    wrap.flush()
    return "".join(out)


async def _spin(t0: float) -> None:
    while True:
        print(f"\r\033[2mthinking {int(time.monotonic() - t0)}s\033[0m", end="", flush=True)
        await asyncio.sleep(0.5)


def _use_responses() -> bool:
    v = os.getenv("QWM_RESPONSES", "").strip().lower()
    if v in ("1", "true", "yes"):
        return True
    if v in ("0", "false", "no"):
        return False
    return "opencode.ai" in BASE


def _num_env(name: str, default: float) -> float | None:
    raw = os.getenv(name, str(default)).strip().lower()
    if raw in ("", "0", "off", "none", "false"):
        return None
    try:
        return float(raw)
    except ValueError:
        return default


def _conc() -> int:
    """QWM_CONCURRENCY bounds tasks in flight (scanner candidates, sub-agents); default 4."""
    return max(1, int(_num_env("QWM_CONCURRENCY", 4) or 4))


def _timeout() -> aiohttp.ClientTimeout:
    # a stream can legitimately run for minutes; sock_read is the stall guard
    return aiohttp.ClientTimeout(
        total=_num_env("QWM_STREAM_TIMEOUT", 600),
        sock_connect=30,
        sock_read=_num_env("QWM_STREAM_READ_TIMEOUT", 180),
    )


def _to_responses(messages: list[dict], tools: list[dict] | None = None) -> tuple[str, list[dict], list[dict] | None]:
    sys_parts: list[str] = []
    inp: list[dict] = []
    for m in messages:
        role = m.get("role")
        if role == "system":
            if m.get("content"):
                sys_parts.append(m["content"])
        elif role == "user":
            inp.append({"role": "user", "content": m.get("content") or ""})
        elif role == "assistant":
            if m.get("content"):
                inp.append({"role": "assistant", "content": m["content"]})
            for tc in m.get("tool_calls") or []:
                fn = tc.get("function") or {}
                inp.append({
                    "type": "function_call",
                    "call_id": tc.get("id", ""),
                    "name": fn.get("name", ""),
                    "arguments": fn.get("arguments", ""),
                })
        elif role == "tool":
            inp.append({
                "type": "function_call_output",
                "call_id": m.get("tool_call_id", ""),
                "output": m.get("content") if isinstance(m.get("content"), str) else json.dumps(m.get("content") or ""),
            })
    r_tools = None
    if tools:
        r_tools = [
            {"type": "function", **t["function"]} if "function" in t else t
            for t in tools
        ]
    return "\n\n".join(sys_parts), inp, r_tools


def _norm_usage(u: dict | None) -> dict | None:
    if not u or "prompt_tokens" in u:
        return u
    return {
        **u,
        "prompt_tokens": u.get("input_tokens", 0),
        "completion_tokens": u.get("output_tokens", 0),
        "prompt_tokens_details": u.get("input_tokens_details") or {},
        "completion_tokens_details": u.get("output_tokens_details") or {},
    }


_EMOJI_RE = re.compile(
    r"[\U0001F1E6-\U0001F1FF\U0001F300-\U0001FAFF\u2600-\u27BF\u231A-\u231B\u23E9-\u23FA\u2B50\u2B55\ufe0f]"
)


def _strip_emojis(text: str) -> str:
    """Strip Unicode emojis and pictographs so terminal output stays emoji-free."""
    return _EMOJI_RE.sub("", text) if text else text


def feed(chunk: dict, text: list, think: list, calls: dict, emit=_print) -> None:
    if typ := chunk.get("type"):
        if typ in ("response.reasoning_summary_text.delta", "response.reasoning_text.delta"):
            if piece := _strip_emojis(chunk.get("delta") or ""):
                think.append(piece)
                emit(piece, True)
        elif typ == "response.output_text.delta":
            if piece := _strip_emojis(chunk.get("delta") or ""):
                if not text and think:
                    emit("\n")
                text.append(piece)
                emit(piece)
        elif typ == "response.output_item.added":
            item = chunk.get("item") or {}
            if item.get("type") == "function_call":
                calls.setdefault(
                    chunk.get("output_index", 0),
                    {
                        "id": item.get("call_id") or item.get("id") or "",
                        "type": "function",
                        "function": {"name": item.get("name", ""), "arguments": item.get("arguments", "")},
                    },
                )
        elif typ == "response.function_call_arguments.delta":
            slot = calls.setdefault(
                chunk.get("output_index", 0),
                {"id": "", "type": "function", "function": {"name": "", "arguments": ""}},
            )
            if piece := chunk.get("delta"):
                slot["function"]["arguments"] += piece
        elif typ == "response.output_item.done":
            item = chunk.get("item") or {}
            if item.get("type") == "function_call":
                slot = calls.setdefault(
                    chunk.get("output_index", 0),
                    {"id": "", "type": "function", "function": {"name": "", "arguments": ""}},
                )
                if cid := (item.get("call_id") or item.get("id")):
                    slot["id"] = cid
                if name := item.get("name"):
                    slot["function"]["name"] = name
                if item.get("arguments"):
                    slot["function"]["arguments"] = item["arguments"]
        return

    for choice in chunk.get("choices") or []:
        delta = choice.get("delta") or {}
        if piece := _strip_emojis(delta.get("reasoning_content") or ""):
            think.append(piece)
            emit(piece, True)
        if piece := _strip_emojis(delta.get("content") or ""):
            if not text and think:
                emit("\n\n")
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

_DSML_MARK_RE = re.compile(r"</?[|｜]DSML[|｜]")
_DSML_BLOCK_RE = re.compile(r"<[|｜]DSML[|｜]\s*(?:tool_)?calls\s*>")
_DSML_INVOKE_OPEN_RE = re.compile(r"<[|｜]DSML[|｜]\s*invoke\b")
_DSML_PREFIXES = ("<|DSML|", "<｜DSML｜", "</|DSML|", "</｜DSML｜")
_MAX_DSML_BLOCKS = 3
_MAX_DSML_INVOKES = 20


class _DsmlFilter:
    """Suppress leaked DSML markup per stream channel while holding back only minimal '<...' prefixes."""

    def __init__(self, sink):
        self._sink = sink
        self._buf = {False: "", True: ""}
        self._muted = {False: False, True: False}

    def feed(self, s: str, dim: bool = False) -> None:
        if not s or self._muted[dim]:
            return
        buf = self._buf[dim] + s
        if m := _DSML_MARK_RE.search(buf):
            if m.start() > 0:
                self._sink(buf[:m.start()], dim)
            self._buf[dim] = ""
            self._muted[dim] = True
            return
        hold = 0
        tail = buf[-9:]
        idx = tail.rfind("<")
        if idx != -1:
            cand = tail[idx:]
            if any(p.startswith(cand) for p in _DSML_PREFIXES):
                hold = len(cand)
        if hold:
            if len(buf) > hold:
                self._sink(buf[:-hold], dim)
            self._buf[dim] = buf[-hold:]
        else:
            self._sink(buf, dim)
            self._buf[dim] = ""

    def flush(self) -> None:
        for dim in (True, False):
            if not self._muted[dim] and self._buf[dim]:
                self._sink(self._buf[dim], dim)
            self._buf[dim] = ""


def _headers(key: str, sid: str) -> dict[str, str]:
    hdrs = {"Authorization": f"Bearer {key}", "User-Agent": "qwm"}
    if "opencode.ai" in BASE:
        hdrs["x-opencode-session"] = sid
    return hdrs


async def stream(
        session,
        messages,
        *,
        tools=None,
        sid,
        model=None,
        effort=None,
        temp=None,
        temperature: float | None = None,
        emit=_print
) -> Reply:
    key = os.environ.get("QWM_API_KEY", "").strip()
    if not key:
        raise RuntimeError("QWM_API_KEY is not set")
    responses = _use_responses()
    eff = effort if effort is not None else EFFORT
    eff_temp = temperature if temperature is not None else temp
    t = os.getenv("QWM_TEMP") if eff_temp is None else eff_temp
    max_tok = int(_num_env("QWM_MAX_TOKENS", 16384) or 16384)

    if responses:
        instr, inp, r_tools = _to_responses(messages, tools)
        payload = {
            "model": model or MODEL,
            "input": inp,
            "max_output_tokens": max_tok,
            "stream": True,
        }
        if instr:
            payload["instructions"] = instr
        if eff and eff != "off":
            payload["reasoning"] = {"effort": eff}
        if t not in (None, ""):
            payload["temperature"] = float(t)
        if r_tools:
            payload["tools"] = r_tools
        endpoint = f"{BASE}/responses"
    else:
        payload = {
            "model": model or MODEL,
            "messages": messages,
            "max_tokens": max_tok,
            "stream": True,
            "stream_options": {"include_usage": True},
        }
        if eff and eff != "off":
            payload["reasoning_effort"] = eff
        if t not in (None, ""):
            payload["temperature"] = float(t)
        if tools:
            payload["tools"] = tools
        endpoint = f"{BASE}/chat/completions"

    headers = _headers(key, sid)


    t0 = time.monotonic()
    attempts = 0
    empty_retries = 0
    spin = asyncio.create_task(_spin(t0)) if emit is _print else None
    spin_done = False
    wrap = _Wrap(w, lambda s: print(s, end="", flush=True)) if emit is _print and (w := _text_width()) else None

    def stop_spin() -> None:
        nonlocal spin_done
        if spin and not spin_done:
            spin_done = True
            spin.cancel()
            print("\r\033[K", end="", flush=True)

    def on_emit(s: str, dim: bool = False) -> None:
        stop_spin()
        if wrap:
            wrap.feed(s, dim)
        else:
            emit(s, dim)

    try:
        while True:
            a0 = time.monotonic()
            ttft = 0.0
            text, think, calls, usage, incomplete = [], [], {}, None, ""
            dsml_filter = _DsmlFilter(on_emit)
            dsml_blocks = dsml_invokes = 0
            tail_text = tail_think = ""
            try:
                async with session.post(
                    endpoint,
                    json=payload,
                    headers=headers,
                    timeout=_timeout(),
                ) as r:
                    if r.status >= 400:
                        stop_spin()
                        body = await r.text()
                        try:
                            e = json.loads(body)["error"]
                            msg = f"{r.status} {e.get('code') or e.get('type') or ''}: {e.get('message')}"
                        except (ValueError, KeyError):
                            msg = f"{r.status}: {body[:300]}"
                        low = msg.lower()
                        if "temperature" in payload and "temperature" in low and ("unsupported" in low or "not supported" in low):
                            # some models reject the parameter; the same request works without it
                            payload.pop("temperature")
                            continue
                        raise RuntimeError(msg)

                    try:
                        async for raw in r.content:
                            line = raw.decode(errors="replace").strip()
                            if not line.startswith("data:"):
                                continue
                            data = line[5:].strip()
                            if data == "[DONE]":
                                break
                            try:
                                chunk = json.loads(data)
                            except ValueError:
                                continue
                            typ = chunk.get("type")
                            if typ in ("error", "response.failed"):
                                stop_spin()
                                err = chunk.get("error") or (chunk.get("response") or {}).get("error") or {}
                                raise RuntimeError(f"{err.get('code') or err.get('type') or typ}: {err.get('message') or chunk}")
                            if chunk.get("usage"):
                                usage = chunk["usage"]
                            elif typ in ("response.completed", "response.incomplete"):
                                resp_obj = chunk.get("response") or {}
                                usage = _norm_usage(resp_obj.get("usage"))
                                if typ == "response.incomplete":
                                    incomplete = str((resp_obj.get("incomplete_details") or {}).get("reason") or "incomplete")
                            if ttft == 0.0 and (
                                (chunk.get("choices") or [{}])[0].get("delta")
                                or typ in (
                                    "response.output_item.added",
                                    "response.reasoning_summary_text.delta",
                                    "response.reasoning_text.delta",
                                    "response.output_text.delta",
                                    "response.function_call_arguments.delta",
                                )
                            ):
                                ttft = time.monotonic() - a0
                            prev_t, prev_k = len(text), len(think)
                            feed(chunk, text, think, calls, dsml_filter.feed)
                            for is_think, added_s in (
                                (False, "".join(text[prev_t:])),
                                (True, "".join(think[prev_k:])),
                            ):
                                if not added_s:
                                    continue
                                prev_tail = tail_think if is_think else tail_text
                                combined = prev_tail + added_s
                                cut = len(prev_tail)
                                dsml_blocks += sum(1 for m in _DSML_BLOCK_RE.finditer(combined) if m.end() > cut)
                                dsml_invokes += sum(1 for m in _DSML_INVOKE_OPEN_RE.finditer(combined) if m.end() > cut)
                                new_tail = combined[-28:]
                                if is_think:
                                    tail_think = new_tail
                                else:
                                    tail_text = new_tail
                            if dsml_blocks >= _MAX_DSML_BLOCKS or dsml_invokes >= _MAX_DSML_INVOKES:
                                incomplete = "dsml_loop"
                                break
                    finally:
                        dsml_filter.flush()
                if not text and not calls and empty_retries == 0 and incomplete != "dsml_loop":
                    empty_retries += 1
                    if incomplete == "max_output_tokens":
                        for tok_k in ("max_output_tokens", "max_tokens"):
                            if tok_k in payload:
                                payload[tok_k] = min(32768, int(payload[tok_k]) * 2)
                    else:
                        await asyncio.sleep(1)
                    continue
                break
            except (aiohttp.ClientError, TimeoutError) as e:
                stop_spin()
                # a retry after partial output would print the text twice
                if ttft != 0.0 or attempts >= 2:
                    raise
                attempts += 1
                print(f"\033[2mnetwork error: {e}, retry {attempts}/2\033[0m")
                await asyncio.sleep(2)
                if spin:
                    with contextlib.suppress(asyncio.CancelledError):
                        await spin
                    spin = asyncio.create_task(_spin(t0))
                    spin_done = False
    finally:
        if spin:
            stop_spin()
            with contextlib.suppress(asyncio.CancelledError):
                await spin
        if wrap:
            wrap.flush()

    return Reply(
        text="".join(text),
        calls=[calls[i] for i in sorted(calls)],
        usage=usage,
        elapsed=time.monotonic() - t0,
        ttft=ttft,
        model=payload["model"],
        effort=eff if eff and eff != "off" else "",
        incomplete=incomplete,
    )


async def _cached_json(session, url: str, cache_name: str, headers: dict | None = None, ttl: int = 86400):
    cp = _cache_dir() / cache_name
    if cp.is_file() and time.time() - cp.stat().st_mtime < ttl:
        try:
            return json.loads(cp.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
    hdrs = {"User-Agent": "qwm", **(headers or {})}
    try:
        async with session.get(url, headers=hdrs, timeout=aiohttp.ClientTimeout(total=15)) as r:
            if r.status >= 400:
                return None
            data = await r.json(content_type=None)
    except (aiohttp.ClientError, TimeoutError, ValueError):
        return None
    try:
        cp.parent.mkdir(parents=True, exist_ok=True)
        cp.write_text(json.dumps(data), encoding="utf-8")
    except OSError:
        pass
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

    cp = _cache_dir() / "cache_aa_web.json"
    if cp.is_file() and time.time() - cp.stat().st_mtime < 86400:
        try:
            return json.loads(cp.read_text(encoding="utf-8"))
        except (OSError, ValueError):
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
        try:
            cp.parent.mkdir(parents=True, exist_ok=True)
            cp.write_text(json.dumps(scores), encoding="utf-8")
        except OSError:
            pass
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
        info = _md_info(md, mid)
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
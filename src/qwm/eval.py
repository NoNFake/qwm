import json, re, time, uuid
from pathlib import Path
import aiohttp

from .chat import _usage_cost, stream
from .tools import SCHEMAS, run


def check_case(case: dict, text: str, tools_used: list[str]) -> list[str]:
    errs: list[str] = []
    for pat in case.get("expect", []):
        if not re.search(pat, text, re.I):
            errs.append(f"missing:{pat}")
    for pat in case.get("forbid", []):
        if re.search(pat, text, re.I):
            errs.append(f"forbidden:{pat}")
    for t in case.get("need_tool", []):
        if t not in tools_used:
            errs.append(f"need_tool:{t}")
    for t in case.get("forbid_tool", []):
        if t in tools_used:
            errs.append(f"forbid_tool:{t}")
    return errs


async def _eval_case(session, system: str, model: str, case: dict, effort: str = "") -> dict:
    msgs = ([{"role": "system", "content": system}] if system else []) + [
        {"role": "user", "content": case["prompt"]}
    ]
    sid = uuid.uuid4().hex
    tools_used: list[str] = []
    cost = in_tok = out_tok = 0
    t0 = time.monotonic()
    text = ""

    async def deny(_: str) -> bool:
        return False

    for rnd in range(5):
        final = rnd == 4
        reply = await stream(
            session, msgs, tools=None if final else SCHEMAS, sid=sid, model=model, effort=effort, temp=0.0,
            emit=lambda *_: None,
        )
        u = reply.usage or {}
        cost += _usage_cost(reply.usage, reply.model)[0]
        in_tok += u.get("prompt_tokens", 0)
        out_tok += u.get("completion_tokens", 0)
        if final or not reply.calls:
            text = reply.text
            break
        msgs.append({"role": "assistant", "content": reply.text or None, "tool_calls": reply.calls})
        for call in reply.calls:
            name = call["function"]["name"]
            tools_used.append(name)
            try:
                args = json.loads(call["function"]["arguments"] or "{}")
            except json.JSONDecodeError:
                res = "error: invalid JSON"
            else:
                res = (
                    await run(name, args, deny)
                    if isinstance(args, dict)
                    else "error: tool arguments must be a JSON object"
                )
            msgs.append({"role": "tool", "tool_call_id": call["id"], "content": res})

    errs = check_case(case, text, tools_used)
    return {
        "name": case["name"],
        "ok": not errs,
        "errs": errs,
        "cost": cost,
        "in": in_tok,
        "out": out_tok,
        "elapsed": time.monotonic() - t0,
    }


async def run_eval(system: str, models: list[str], effort: str = "", path: Path = Path("evals.json")) -> None:
    cases = json.loads(path.read_text(encoding="utf-8"))
    report = []
    eff = effort if effort and effort != "off" else ""
    async with aiohttp.ClientSession(trust_env=True) as session:
        for model in models:
            tag = f"{model} ({eff})" if eff else model
            print(f"\n=== {tag} ===")
            results = []
            for c in cases:
                try:
                    r = await _eval_case(session, system, model, c, eff)
                except Exception as e:
                    r = {"name": c["name"], "ok": False, "errs": [str(e)], "cost": 0.0, "in": 0, "out": 0, "elapsed": 0.0}
                status = "PASS" if r["ok"] else f"FAIL ({', '.join(r['errs'])})"
                print(f"  {r['name']:<16} {status}  ${r['cost']:.5f}  {r['elapsed']:.1f}s")
                results.append(r)
            passed = sum(r["ok"] for r in results)
            tot_cost = sum(r["cost"] for r in results)
            tot_in = sum(r["in"] for r in results)
            tot_out = sum(r["out"] for r in results)
            tot_t = sum(r["elapsed"] for r in results)
            print(f"SUM {tag}: {passed}/{len(results)} pass · ${tot_cost:.5f} · {tot_in} in / {tot_out} out · {tot_t:.1f}s")
            report.append({"model": model, "effort": eff or "default", "passed": passed, "total": len(results), "cost": tot_cost, "cases": results})

    out = Path.cwd() / ".qwm" / f"eval_{int(time.time())}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nsaved: {out}")

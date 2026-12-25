import asyncio, json, re, tempfile, time, uuid
from pathlib import Path
import aiohttp

from .chat import _usage_cost, stream
from .progress import quiet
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
    cases = [c for c in json.loads(path.read_text(encoding="utf-8")) if "prompt" in c]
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


async def _eval_side(
    session,
    files: dict[str, str],
    model: str,
    effort: str,
    prompt_mode: str,
    critic: bool,
    critic_model: str | None,
    max_tries: int,
) -> dict:
    from . import poc, slice as sl, triage

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        for rel, content in files.items():
            fp = root / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(content, encoding="utf-8")
        cands = [c for c in sl.scan(root, reachable_only=True) if c["kind"] == "sink"]
        t_stats = {"cost": 0.0}
        p_stats = {"cost": 0.0}
        p_diag: dict = {}
        kept = await triage.run(
            cands, model, effort, out_path=None, session=session, repo=root,
            prompt_mode=prompt_mode, critic=critic, critic_model=critic_model, stats=t_stats,
        )
        proved = await poc.run(
            kept, root, model, effort, out_path=None, session=session,
            approve=None, max_tries=max_tries, stats=p_stats, diag=p_diag,
        ) if kept else []
        return {
            "cands": len(cands),
            "kept": len(kept),
            "proved": len(proved),
            "sink_hit": any(r.get("sink_hit") for r in proved),
            "triage_cost": t_stats["cost"],
            "poc_cost": p_stats["cost"],
            "poc_diag": p_diag,
            "cost": t_stats["cost"] + p_stats["cost"],
        }


async def run_ab_eval(
    model: str,
    critic_model: str | None = None,
    effort: str = "",
    path: Path = Path("evals.json"),
    pairs: list[dict] | None = None,
    session=None,
) -> list[dict]:
    """Run paired (vul, fix) A/B evaluation across baseline, hypothesis, and full configs."""
    from .triage import default_critic_model

    if pairs is None:
        pairs = [x for x in json.loads(path.read_text(encoding="utf-8")) if x.get("kind") == "vul_fix"]
    cmodel = critic_model or default_critic_model(model)
    configs = [
        ("baseline", "legacy", False, None, 1),
        ("hypothesis", "hypothesis", False, None, 1),
        ("full", "hypothesis", True, cmodel, 3),
    ]
    own = session is None
    if own:
        session_cm = aiohttp.ClientSession(trust_env=True)
        session = await session_cm.__aenter__()

    summary_rows: list[dict] = []
    sem = asyncio.Semaphore(4)
    quiet(True)
    try:
        for cfg_name, pmode, use_critic, cfg_cmodel, tries in configs:
            print(f"\n=== AB [{cfg_name}] model={model}" + (f" critic={cfg_cmodel}" if use_critic else "") + f" max_tries={tries} ===")

            async def eval_pair(
                pair: dict,
                _pmode=pmode,
                _use_critic=use_critic,
                _cfg_cmodel=cfg_cmodel,
                _tries=tries,
            ) -> dict:
                async with sem:
                    vul_r, fix_r = await asyncio.gather(
                        _eval_side(session, pair["vul"], model, effort, _pmode, _use_critic, _cfg_cmodel, _tries),
                        _eval_side(session, pair["fix"], model, effort, _pmode, _use_critic, _cfg_cmodel, _tries),
                    )
                    return {"name": pair["name"], "cwe": pair.get("cwe", ""), "vul": vul_r, "fix": fix_r}

            results = await asyncio.gather(*(eval_pair(p) for p in pairs))
            n = len(results)
            fix_fp = sum(1 for r in results if r["fix"]["kept"] > 0)
            fix_poc_fp = sum(1 for r in results if r["fix"]["proved"] > 0)
            vul_tp = sum(1 for r in results if r["vul"]["kept"] > 0)
            vul_hits = sum(1 for r in results if r["vul"]["sink_hit"])
            tot_cost = sum(r["vul"]["cost"] + r["fix"]["cost"] for r in results)
            cost_per_bug = (tot_cost / vul_hits) if vul_hits else None
            row = {
                "config": cfg_name,
                "model": model,
                "critic_model": cfg_cmodel if use_critic else "",
                "max_tries": tries,
                "pairs": n,
                "fix_triage_fp": fix_fp,
                "fix_fp_pct": (fix_fp * 100.0 / n) if n else 0.0,
                "fix_poc_fp": fix_poc_fp,
                "vul_triage_tp": vul_tp,
                "vul_sink_hit": vul_hits,
                "vul_sink_hit_pct": (vul_hits * 100.0 / n) if n else 0.0,
                "total_cost": tot_cost,
                "cost_per_confirmed_bug": cost_per_bug,
                "cases": results,
            }
            summary_rows.append(row)
            for r in results:
                v_tag = "HIT" if r["vul"]["sink_hit"] else ("TRIAGE" if r["vul"]["kept"] else "MISS")
                f_tag = "FP_POC" if r["fix"]["proved"] else ("FP" if r["fix"]["kept"] else "OK")
                print(f"  {r['name']:<26} vul={v_tag:<6} fix={f_tag:<6} ${(r['vul']['cost'] + r['fix']['cost']):.4f}")
    finally:
        quiet(False)
        if own:
            await session_cm.__aexit__(None, None, None)

    print("\n=== A/B Summary ===")
    print(f"{'config':<12} {'fix_FP%':>9} {'fix_PoC_FP':>11} {'vul_HIT%':>10} {'cost_total':>11} {'$/bug':>10}")
    for row in summary_rows:
        cpb = f"${row['cost_per_confirmed_bug']:.4f}" if row["cost_per_confirmed_bug"] is not None else "n/a"
        print(
            f"{row['config']:<12} "
            f"{row['fix_fp_pct']:>6.1f}%({row['fix_triage_fp']}/{row['pairs']}) "
            f"{row['fix_poc_fp']:>6}/{row['pairs']:<4} "
            f"{row['vul_sink_hit_pct']:>6.1f}%({row['vul_sink_hit']}/{row['pairs']}) "
            f"${row['total_cost']:>9.4f} "
            f"{cpb:>10}"
        )

    out = Path.cwd() / ".qwm" / f"eval_ab_{int(time.time())}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary_rows, indent=2), encoding="utf-8")
    print(f"\nsaved: {out}")
    return summary_rows

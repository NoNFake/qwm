"""Standalone offline selftest for qwm.osint (`python -m qwm.osint --selftest`)."""
import argparse
import asyncio
import contextlib
import json
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from ..chat import Reply
from ..tools import passive_block, run as run_core_tool
from . import DEFAULT_MAX_HOPS, OsintGraph, detect_noise, save_evidence, verify_evidence
from .collect import check_opsec, collect
from .correlate import critique_relation
from .dossier import export_all
from .guide import format_osint_guide
from .tools import osint_tool_schemas, run_osint_tool


def selftest() -> None:
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)

        # 1. Graph WAL mode, noise filtering, and hop budget
        with OsintGraph(root=root) as g:
            jm = g.conn.execute("PRAGMA journal_mode").fetchone()[0]
            assert str(jm).lower() == "wal", jm

            assert detect_noise("ip", "104.16.1.1") == "cdn:cloudflare"
            assert detect_noise("ip", "151.101.1.1") == "cdn:fastly"
            assert detect_noise("ip", "8.8.8.8") == "public_dns"
            assert detect_noise("ip", "93.184.215.14") == ""
            assert detect_noise("ip", "198.51.100.10") == "non_public_ip"
            assert detect_noise("email", "123+alice@users.noreply.github.com") == "noreply_email"
            assert detect_noise("email", "alice@corp.example") == ""
            assert detect_noise("domain", "gmail.com") == "public_mail_provider"
            assert detect_noise("domain", "ns1.cloudflare.com") == "shared_infra"
            assert detect_noise("domain", "corp.example") == ""

            g.add_entity("domain", "corp.example", hop=0)
            g.add_entity("domain", "api.corp.example", hop=1)
            g.add_entity("domain", "deep.corp.example", hop=2)
            g.add_entity("ip", "104.16.1.1", hop=1)
            assert g.can_pivot("domain", "corp.example", max_hops=2) == (True, "hop:0")
            assert g.can_pivot("domain", "api.corp.example", max_hops=2) == (True, "hop:1")
            ok_hop2, why_hop2 = g.can_pivot("domain", "deep.corp.example", max_hops=2)
            assert not ok_hop2 and why_hop2.startswith("hop_budget:")
            ok_cdn, why_cdn = g.can_pivot("ip", "104.16.1.1", max_hops=2)
            assert not ok_cdn and why_cdn == "noise:cdn:cloudflare"

        # 2. Evidence Chain of Custody (0o600, SHA-256, tamper check, symlink refusal)
        ev1 = save_evidence(b'{"a":1}', source_family="ct_log", tier="primary", url="https://crt.sh/?q=x", root=root)
        ev_path = root / ev1["path"]
        assert (ev_path.stat().st_mode & 0o777) == 0o600
        assert verify_evidence(ev_path, ev1["sha256"])
        ev_path.write_bytes(b'{"a":2}')
        assert not verify_evidence(ev_path, ev1["sha256"])
        ev_path.write_bytes(b'{"a":1}')  # restore for subsequent checks

        sym_target = root / "outside.txt"
        sym_target.write_text("orig", encoding="utf-8")
        bad_ev = save_evidence(b"symtest", source_family="test", tier="primary", url="https://t", root=root)
        bad_p = root / bad_ev["path"]
        bad_p.unlink()
        bad_p.symlink_to(sym_target)
        assert not verify_evidence(bad_p, bad_ev["sha256"])

        # 3. Berkeley Protocol 3-source state machine & echo-chamber deduplication
        with OsintGraph(root=root) as g:
            s_id, _ = g.add_entity("domain", "auth.corp.example", hop=1)
            d_id, _ = g.add_entity("domain", "corp.example", hop=0)
            rel_id = g.add_relation(s_id, d_id, "subdomain_of", evidence_meta=ev1, summary="ct 1")
            assert g.get_relation_bundle(rel_id)["relation"]["status"] == "LEAD"

            # Same source_family ("ct_log") with a different file stays LEAD
            ev1_dup = save_evidence(b'{"a":11}', source_family="ct_log", tier="primary", url="https://crt.sh/?q=y", root=root)
            g.add_evidence(ev1_dup, relation_id=rel_id, summary="ct mirror")
            assert g.recompute_status(rel_id) == "LEAD"

            # 2nd distinct source_family -> HYPOTHESIS
            ev2 = save_evidence(b'{"wb":1}', source_family="web_archive", tier="primary", url="https://web.archive.org/x", root=root)
            g.add_evidence(ev2, relation_id=rel_id, summary="wayback")
            assert g.recompute_status(rel_id) == "HYPOTHESIS"

            # 3rd distinct primary source_family without critic -> still HYPOTHESIS
            ev3 = save_evidence(b'{"dns":1}', source_family="dns_resolver", tier="primary", url="https://dns.google/x", root=root)
            g.add_evidence(ev3, relation_id=rel_id, summary="dns")
            assert g.recompute_status(rel_id) == "HYPOTHESIS"

            # Critic PROMOTE promotes 3-source primary relation to VERIFIED
            assert g.record_critic(rel_id, "PROMOTE", "3 independent primary sources") == "VERIFIED"
            # Critic REFUTE moves relation to REFUTED
            assert g.record_critic(rel_id, "REFUTE", "shared alias") == "REFUTED"

            # Account/person rule: 2 primary + 1 secondary + PROMOTE -> VERIFIED
            u_id, _ = g.add_entity("username", "octodev", hop=0)
            e_id, _ = g.add_entity("email", "octo@acme.example", hop=1)
            ev_p1 = save_evidence(b"gh", source_family="code_host", tier="primary", url="https://api.github.com/users/octodev", root=root)
            ev_p2 = save_evidence(b"gl", source_family="gitlab", tier="primary", url="https://gitlab.com/api/v4/users?username=octodev", root=root)
            ev_s1 = save_evidence(b"gv", source_family="gravatar", tier="secondary", url="https://gravatar.com/x.json", root=root)
            u_rel = g.add_relation(u_id, e_id, "uses_email", evidence_meta=ev_p1, summary="gh")
            g.add_evidence(ev_p2, relation_id=u_rel, summary="gl")
            g.add_evidence(ev_s1, relation_id=u_rel, summary="gv")
            assert g.record_critic(u_rel, "PROMOTE", "2 primary + 1 secondary corroboration") == "VERIFIED"

            # Domain/infra relation with 2 primary + 1 secondary + PROMOTE stays HYPOTHESIS
            d1_id, _ = g.add_entity("domain", "sub2.acme.example", hop=1)
            d2_id, _ = g.add_entity("domain", "acme.example", hop=0)
            dom_rel = g.add_relation(d1_id, d2_id, "subdomain_of", evidence_meta=ev1, summary="ct")
            g.add_evidence(ev2, relation_id=dom_rel, summary="wb")
            g.add_evidence(ev_s1, relation_id=dom_rel, summary="secondary")
            assert g.record_critic(dom_rel, "PROMOTE", "only 2 primary") == "HYPOTHESIS"

        # 4. OPSEC enforcement & passive_block in tools.run
        assert check_opsec("crtsh", "passive") is None
        assert check_opsec("dns", "passive") is not None
        assert check_opsec("rdap", "passive") is not None
        assert check_opsec("http_trackers", "passive") is not None
        assert check_opsec("dns", "semi-passive") is None
        assert check_opsec("http_trackers", "semi-passive") is not None
        assert check_opsec("http_trackers", "active", target="app.example.org", scope="") is not None
        assert check_opsec("http_trackers", "active", target="evil.org", scope="*.example.org") is not None
        assert check_opsec("http_trackers", "active", target="app.example.org", scope="*.example.org") is None

        assert passive_block("curl https://target.example/admin", "target.example") == ["target.example"]
        assert passive_block("curl https://crt.sh/?id=12345") == []

        import os
        keep_opsec = os.environ.get("QWM_OPSEC")
        os.environ["QWM_OPSEC"] = "passive"
        try:
            async def _allow(_q: str) -> bool:
                return True

            blk_msg = asyncio.run(run_core_tool("bash", {"cmd": "curl https://target.example"}, _allow, root=root))
            assert blk_msg.startswith("blocked:") and "target.example" in blk_msg, blk_msg
        finally:
            os.environ.pop("QWM_OPSEC", None) if keep_opsec is None else os.environ.__setitem__("QWM_OPSEC", keep_opsec)

        # 5. Offline mocked collectors + git_local
        mock_map: dict[str, tuple[bytes, int, dict]] = {
            "https://crt.sh/?q=%25.acme.example&output=json": (
                json.dumps([
                    {"name_value": "*.dev.acme.example\napp.acme.example", "issuer_name": "Let's Encrypt"},
                ]).encode(),
                200,
                {},
            ),
            "https://web.archive.org/cdx/search/cdx?url=*.acme.example/*&output=json&fl=original,timestamp,statuscode&collapse=urlkey&limit=200": (
                json.dumps([
                    ["original", "timestamp", "statuscode"],
                    ["https://dev.acme.example/login", "20230101120000", "200"],
                ]).encode(),
                200,
                {},
            ),
            "https://api.github.com/users/octodev": (
                json.dumps({"login": "octodev", "name": "Octo", "company": "@AcmeCorp", "blog": "acme.example", "email": "octo@acme.example"}).encode(),
                200,
                {},
            ),
            "https://api.github.com/users/octodev/repos?per_page=30&sort=updated": (
                json.dumps([{"full_name": "octodev/tool", "html_url": "https://github.com/octodev/tool", "fork": False}]).encode(),
                200,
                {},
            ),
            "https://api.github.com/users/octodev/events/public?per_page=30": (
                json.dumps([
                    {"created_at": "2025-05-01T14:22:00Z", "payload": {"commits": [{"author": {"email": "1+octo@users.noreply.github.com"}}]}},
                    {"created_at": "2025-05-01T14:55:00Z", "payload": {}},
                ]).encode(),
                200,
                {},
            ),
            "https://gravatar.com/ef652651f6e5fb2c5884a02d062fa8fa.json": (
                json.dumps({
                    "entry": [{
                        "preferredUsername": "octodev",
                        "accounts": [{"username": "octodev_x", "shortname": "twitter"}],
                        "urls": [{"value": "https://acme.example"}],
                    }]
                }).encode(),
                200,
                {},
            ),
            "https://rdap.org/domain/acme.example": (
                json.dumps({
                    "handle": "DOM-1",
                    "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Acme Corp"]]]}],
                    "nameservers": [{"ldhName": "ns1.cloudflare.com"}],
                }).encode(),
                200,
                {},
            ),
            "https://dns.google/resolve?name=acme.example&type=A": (
                json.dumps({"Answer": [{"data": "104.16.10.10"}, {"data": "93.184.215.42"}]}).encode(),
                200,
                {},
            ),
            "https://dns.google/resolve?name=acme.example&type=AAAA": (b"{}", 200, {}),
            "https://dns.google/resolve?name=acme.example&type=MX": (
                json.dumps({"Answer": [{"data": "10 mail.acme.example."}]}).encode(),
                200,
                {},
            ),
            "https://dns.google/resolve?name=acme.example&type=NS": (
                json.dumps({"Answer": [{"data": "ns1.cloudflare.com."}]}).encode(),
                200,
                {},
            ),
            "https://dns.google/resolve?name=acme.example&type=TXT": (
                json.dumps({"Answer": [{"data": "v=spf1 include:_spf.acme.example ~all"}, {"data": "google-site-verification=abc123"}]}).encode(),
                200,
                {},
            ),
            "https://dns.google/resolve?name=acme.example&type=CNAME": (b"{}", 200, {}),
            "https://keys.openpgp.org/pks/lookup?op=index&options=mr&search=octodev": (
                b"info:1:1\npub:ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234:1:4096:1700000000::\n"
                b"uid:Octo%20Dev%20%3Cocto%40acme.example%3E:1700000000::\n",
                200,
                {},
            ),
            "https://gitlab.com/api/v4/users?username=octodev": (
                json.dumps([{
                    "id": 42, "username": "octodev", "name": "Octo Dev",
                    "web_url": "https://gitlab.com/octodev", "organization": "AcmeCorp",
                    "website_url": "https://acme.example", "public_email": "octo@acme.example",
                }]).encode(),
                200,
                {},
            ),
            "https://gitlab.com/api/v4/users/42/projects?per_page=20&order_by=updated_at": (
                json.dumps([{"path_with_namespace": "octodev/infra", "web_url": "https://gitlab.com/octodev/infra"}]).encode(),
                200,
                {},
            ),
            "https://dev.acme.example": (
                b"<html><script>gtag('config','G-ABCD123456');ym(98765432,'init');</script></html>",
                200,
                {"server": "nginx"},
            ),
        }

        async def mock_fetch(url: str, headers: dict) -> tuple[bytes, int, dict]:
            _ = headers
            return mock_map.get(url, (b"{}", 404, {}))

        # Local git repository for collect_git_local
        git_repo = root / "sample_repo"
        git_repo.mkdir()
        subprocess.run(["git", "init", str(git_repo)], check=True, capture_output=True)
        (git_repo / "README.md").write_text("hi\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(git_repo), "add", "README.md"], check=True, capture_output=True)
        subprocess.run(
            ["git", "-C", str(git_repo), "-c", "user.name=Octo", "-c", "user.email=octo@acme.example",
             "commit", "-m", "init", "--date", "2025-05-01T14:00:00+02:00"],
            check=True, capture_output=True,
        )

        # Also add dev.acme.example dns A record so dev.acme.example has 3 distinct primary sources
        mock_map["https://dns.google/resolve?name=dev.acme.example&type=A"] = (
            json.dumps({"Answer": [{"data": "93.184.215.77"}]}).encode(),
            200,
            {},
        )

        root2 = root / "workspace2"
        root2.mkdir()
        with OsintGraph(root=root2) as g2:
            g2.set_meta("target", "acme.example")
            g2.set_meta("scope", "*.acme.example")
            g2.set_meta("opsec_mode", "active")
            g2.set_meta("max_hops", str(DEFAULT_MAX_HOPS))

            async def _run_collectors():
                r_crt = await collect("crtsh", "acme.example", g2, None, opsec="passive", root=root2, fetch_fn=mock_fetch)
                r_wb = await collect("wayback", "acme.example", g2, None, opsec="passive", root=root2, fetch_fn=mock_fetch)
                r_gh = await collect("github", "octodev", g2, None, opsec="passive", root=root2, fetch_fn=mock_fetch)
                r_gl = await collect("gitlab", "octodev", g2, None, opsec="passive", root=root2, fetch_fn=mock_fetch)
                r_pg = await collect("pgp", "octodev", g2, None, opsec="passive", root=root2, fetch_fn=mock_fetch)
                r_git = await collect("git_local", str(git_repo), g2, None, opsec="passive", root=root2)
                r_gv = await collect("gravatar", "octo@acme.example", g2, None, opsec="passive", root=root2, fetch_fn=mock_fetch)
                r_rd = await collect("rdap", "acme.example", g2, None, opsec="semi-passive", root=root2, fetch_fn=mock_fetch)
                r_dn = await collect("dns", "acme.example", g2, None, opsec="semi-passive", root=root2, fetch_fn=mock_fetch)
                r_ht = await collect("http_trackers", "https://dev.acme.example", g2, None, opsec="active", scope="*.acme.example", root=root2, fetch_fn=mock_fetch)
                return r_crt, r_wb, r_gh, r_gl, r_pg, r_git, r_gv, r_rd, r_dn, r_ht

            results = asyncio.run(_run_collectors())
            for r in results:
                assert r["ok"], r
                assert len(r["summary"]) < 1200, r["summary"]

            # Verify chronolocation & TXT parsing & CDN auto-noise
            gh_ent = g2.get_entity("username", "octodev")
            assert gh_ent and gh_ent["attrs"]["hour_histogram"].get("14") == 2, gh_ent
            cf_ip = g2.get_entity("ip", "104.16.10.10")
            assert cf_ip and cf_ip["noise_reason"] == "cdn:cloudflare", cf_ip
            dom_ent = g2.get_entity("domain", "acme.example")
            assert dom_ent and "_spf.acme.example" in dom_ent["attrs"].get("spf_includes", []), dom_ent
            assert g2.get_entity("tracker_id", "G-ABCD123456") is not None
            assert g2.get_entity("tracker_id", "ym:98765432") is not None
            assert g2.get_entity("pgp_key", "ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234") is not None
            assert g2.get_entity("repo", "octodev/infra") is not None

            # Add 3rd primary source to dev.acme.example -> acme.example (via run_osint_tool manual/add or direct ev)
            ev_rdap_sub = save_evidence(b'{"sub":"dev.acme.example"}', source_family="rdap", tier="primary", url="https://rdap.org/domain/dev.acme.example", root=root2)
            sub_rel = next(
                r for r in g2.list_relations()
                if r["src_value"] == "dev.acme.example" and r["rel_type"] == "subdomain_of"
            )
            g2.add_evidence(ev_rdap_sub, relation_id=sub_rel["id"], summary="rdap corroboration")
            assert g2.recompute_status(sub_rel["id"]) == "HYPOTHESIS"

            cf_rel = next(
                r for r in g2.list_relations()
                if r["dst_value"] == "104.16.10.10" and r["rel_type"] == "resolves_to"
            )

            # 6. Adversarial critic & Dossier + GraphML export
            async def fake_critic(session, messages, **kw):
                body = messages[-1]["content"]
                if "104.16.10.10" in body:
                    return Reply(
                        json.dumps({
                            "refutation_attempts": ["Check 1: Cloudflare ASN IP"],
                            "blocking_factor": "cdn:cloudflare",
                            "decision": "REFUTE",
                            "reason": "IP belongs to Cloudflare CDN proxy",
                        }),
                        [], None, 0.0, 0.0,
                    )
                return Reply(
                    json.dumps({
                        "refutation_attempts": ["Check 1: ct_log + web_archive + rdap"],
                        "blocking_factor": "NONE",
                        "decision": "PROMOTE",
                        "reason": "Three independent primary sources confirm subdomain ownership",
                    }),
                    [], None, 0.0, 0.0,
                )

            c_ok = asyncio.run(critique_relation(None, g2, sub_rel["id"], "deepseek-v4.1-flash", stream_fn=fake_critic))
            assert c_ok and c_ok["new_status"] == "VERIFIED", c_ok
            c_no = asyncio.run(critique_relation(None, g2, cf_rel["id"], "deepseek-v4.1-flash", stream_fn=fake_critic))
            assert c_no and c_no["new_status"] == "REFUTED", c_no

            exp = export_all(g2, root2 / "reports", root=root2)
            assert exp["verified"] == 1 and exp["refuted"] == 1 and exp["evidence_bad"] == 0, exp
            md_txt = Path(exp["md"]).read_text(encoding="utf-8")
            assert "## Verified Facts" in md_txt and "## Chain of Custody" in md_txt and "**OK**" in md_txt
            parsed_json = json.loads(Path(exp["json"]).read_text(encoding="utf-8"))
            assert len(parsed_json["entities"]) >= 5 and len(parsed_json["relations"]) >= 5
            xml_root = ET.fromstring(Path(exp["graphml"]).read_text(encoding="utf-8"))
            assert xml_root.tag.endswith("graphml")

            # Also verify run_osint_tool dispatcher round-trip
            tool_out = asyncio.run(run_osint_tool("osint_graph", {"action": "summary"}, root=root2))
            assert "entities=" in tool_out and "VERIFIED" in tool_out, tool_out

        # 7. Tool schema & orchestrator isolation
        passive_names = {t["function"]["name"] for t in osint_tool_schemas("passive")}
        assert passive_names == {"osint_collect", "osint_graph", "osint_critic", "osint_dossier", "read_file", "search"}
        assert "bash" not in passive_names and "write_file" not in passive_names and "replace" not in passive_names

        active_names = {t["function"]["name"] for t in osint_tool_schemas("active")}
        assert "bash" in active_names

        orch_names = {t["function"]["name"] for t in osint_tool_schemas("passive", orchestrator=True)}
        assert orch_names == {"read_file", "osint_graph", "delegate"}

        # 8. qwm._clean preserves graph.db & evidence/ while cleaning cache/scan artifacts
        from .. import _clean
        clean_dir = root / "clean_ws"
        (clean_dir / ".qwm" / "osint_cache").mkdir(parents=True)
        (clean_dir / ".qwm" / "evidence").mkdir(parents=True)
        (clean_dir / ".qwm" / "candidates.json").write_text("[]", encoding="utf-8")
        (clean_dir / ".qwm" / "osint_cache" / "a.json").write_text("{}", encoding="utf-8")
        (clean_dir / ".qwm" / "graph.db").write_text("sqlite", encoding="utf-8")
        (clean_dir / ".qwm" / "evidence" / "abc.json").write_text("{}", encoding="utf-8")
        with contextlib.chdir(clean_dir):
            n_del, _ = _clean()
        assert n_del == 2
        assert not (clean_dir / ".qwm" / "candidates.json").exists()
        assert not (clean_dir / ".qwm" / "osint_cache" / "a.json").exists()
        assert (clean_dir / ".qwm" / "graph.db").is_file()
        assert (clean_dir / ".qwm" / "evidence" / "abc.json").is_file()

        # 9. OSINT guide sanity
        guide = format_osint_guide()
        for needle in ("--mode osint", "--osint", "osint_dossier.md", "osint_graph.graphml", "Gephi", "LEAD", "VERIFIED", "qwm --clean"):
            assert needle in guide, needle

    print("osint selftest ok")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(prog="python -m qwm.osint")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest()

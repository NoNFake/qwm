"""Standalone offline selftest for qwm.osint (`python -m qwm.osint --selftest`)."""
import argparse
import asyncio
import contextlib
import io
import json
import os
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from ..chat import Reply
from ..tools import passive_block, run as run_core_tool
from . import DEFAULT_MAX_HOPS, OsintGraph, case_dir, case_slug, detect_noise, save_evidence, verify_evidence
from .collect import _parse_platform_hit, check_opsec, collect, generate_handle_variants
from .correlate import critique_relation
from .dossier import export_all
from .guide import format_osint_guide
from .tools import _ensure_home_env, osint_tool_schemas, run_osint_tool


def selftest() -> None:
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)

        # 1. Per-target case isolation & traversal-free slugging
        assert case_slug("@<redacted>") == "<redacted>"
        assert case_slug("NoNFake") == "nonfake"
        assert case_slug("https://Example.COM/") == "example.com"
        trav_slug = case_slug("../../etc/passwd")
        assert "/" not in trav_slug and ".." not in trav_slug, trav_slug
        c1 = case_dir("@<redacted>", root=root)
        c2 = case_dir("NoNFake", root=root)
        assert c1 != c2 and c1.is_relative_to((root / ".qwm" / "osint").resolve())

        with OsintGraph(root=root, case="@<redacted>") as ga, OsintGraph(root=root, case="NoNFake") as gb:
            ga.add_entity("username", "@<redacted>", hop=0, attrs={"aliases": ["@<redacted>"]})
            gb.add_entity("username", "NoNFake", hop=0)
            assert ga.get_entity("username", "<redacted>") is not None
            assert gb.get_entity("username", "<redacted>") is None
            assert ga.get_entity("username", "nonfake") is None
            assert ga.db_path != gb.db_path

        # 2. Graph WAL mode, noise filtering, and hop budget
        with OsintGraph(root=root, case="core_test") as g:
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

        # 3. Evidence Chain of Custody (isolated case dir, 0o600, SHA-256, tamper check, symlink refusal)
        ev1 = save_evidence(
            b'{"a":1}', source_family="ct_log", tier="primary", url="https://crt.sh/?q=x", root=root, case="core_test",
        )
        assert ev1["path"].startswith(".qwm/osint/core_test/evidence/")
        ev_path = root / ev1["path"]
        assert (ev_path.stat().st_mode & 0o777) == 0o600
        assert verify_evidence(ev_path, ev1["sha256"])
        ev_path.write_bytes(b'{"a":2}')
        assert not verify_evidence(ev_path, ev1["sha256"])
        ev_path.write_bytes(b'{"a":1}')

        sym_target = root / "outside.txt"
        sym_target.write_text("orig", encoding="utf-8")
        bad_ev = save_evidence(
            b"symtest", source_family="test", tier="primary", url="https://t", root=root, case="core_test",
        )
        bad_p = root / bad_ev["path"]
        bad_p.unlink()
        bad_p.symlink_to(sym_target)
        assert not verify_evidence(bad_p, bad_ev["sha256"])

        # 4. Berkeley Protocol 3-source state machine & account VERIFIED rule
        with OsintGraph(root=root, case="core_test") as g:
            s_id, _ = g.add_entity("domain", "auth.corp.example", hop=1)
            d_id, _ = g.add_entity("domain", "corp.example", hop=0)
            rel_id = g.add_relation(s_id, d_id, "subdomain_of", evidence_meta=ev1, summary="ct 1")
            assert g.get_relation_bundle(rel_id)["relation"]["status"] == "LEAD"

            ev1_dup = save_evidence(
                b'{"a":11}', source_family="ct_log", tier="primary", url="https://crt.sh/?q=y", root=root, case="core_test",
            )
            g.add_evidence(ev1_dup, relation_id=rel_id, summary="ct mirror")
            assert g.recompute_status(rel_id) == "LEAD"

            ev2 = save_evidence(
                b'{"wb":1}', source_family="web_archive", tier="primary", url="https://web.archive.org/x", root=root, case="core_test",
            )
            g.add_evidence(ev2, relation_id=rel_id, summary="wayback")
            assert g.recompute_status(rel_id) == "HYPOTHESIS"

            ev3 = save_evidence(
                b'{"dns":1}', source_family="dns_resolver", tier="primary", url="https://dns.google/x", root=root, case="core_test",
            )
            g.add_evidence(ev3, relation_id=rel_id, summary="dns")
            assert g.recompute_status(rel_id) == "HYPOTHESIS"

            assert g.record_critic(rel_id, "PROMOTE", "3 independent primary sources") == "VERIFIED"
            assert g.record_critic(rel_id, "REFUTE", "shared alias") == "REFUTED"

            u_id, _ = g.add_entity("username", "octodev", hop=0)
            e_id, _ = g.add_entity("email", "octo@acme.example", hop=1)
            ev_p1 = save_evidence(b"gh", source_family="code_host", tier="primary", url="https://api.github.com/users/octodev", root=root, case="core_test")
            ev_p2 = save_evidence(b"gl", source_family="gitlab", tier="primary", url="https://gitlab.com/api/v4/users?username=octodev", root=root, case="core_test")
            ev_s1 = save_evidence(b"gv", source_family="gravatar", tier="secondary", url="https://gravatar.com/x.json", root=root, case="core_test")
            u_rel = g.add_relation(u_id, e_id, "uses_email", evidence_meta=ev_p1, summary="gh")
            g.add_evidence(ev_p2, relation_id=u_rel, summary="gl")
            g.add_evidence(ev_s1, relation_id=u_rel, summary="gv")
            assert g.record_critic(u_rel, "PROMOTE", "2 primary + 1 secondary corroboration") == "VERIFIED"

            d1_id, _ = g.add_entity("domain", "sub2.acme.example", hop=1)
            d2_id, _ = g.add_entity("domain", "acme.example", hop=0)
            dom_rel = g.add_relation(d1_id, d2_id, "subdomain_of", evidence_meta=ev1, summary="ct")
            g.add_evidence(ev2, relation_id=dom_rel, summary="wb")
            g.add_evidence(ev_s1, relation_id=dom_rel, summary="secondary")
            assert g.record_critic(dom_rel, "PROMOTE", "only 2 primary") == "HYPOTHESIS"

        # 5. OPSEC enforcement & passive_block in tools.run
        assert check_opsec("crtsh", "passive") is None
        assert check_opsec("handle_variants", "passive") is None
        assert check_opsec("username_enum", "passive") is None
        assert check_opsec("web_search", "passive") is None
        assert check_opsec("fetch_page", "passive") is None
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

        keep_opsec = os.environ.get("QWM_OPSEC")
        os.environ["QWM_OPSEC"] = "passive"
        try:
            async def _allow(_q: str) -> bool:
                return True

            blk_msg = asyncio.run(run_core_tool("bash", {"cmd": "curl https://target.example"}, _allow, root=root))
            assert blk_msg.startswith("blocked:") and "target.example" in blk_msg, blk_msg
        finally:
            os.environ.pop("QWM_OPSEC", None) if keep_opsec is None else os.environ.__setitem__("QWM_OPSEC", keep_opsec)

        # 6. Handle permutations + PGP non-email fix + new web collectors + existing collectors
        vars_sd = generate_handle_variants("@<redacted>")
        for expected in ("<redacted>", "<redacted>di", "<redacted>.di", "<redacted>-di", "<redacted>_d"):
            assert expected in vars_sd, (expected, vars_sd)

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
            "https://api.github.com/users/<redacted>": (
                json.dumps({
                    "login": "<redacted>", "html_url": "https://github.com/<redacted>",
                    "name": "<redacted> Di", "company": "@AcmeCorp", "blog": "acme.example",
                    "bio": "builder @<redacted>di_alt", "email": "<redacted>@acme.example",
                }).encode(),
                200,
                {},
            ),
            "https://api.github.com/users/<redacted>/repos?per_page=30&sort=updated": (
                json.dumps([{"full_name": "<redacted>/tool", "html_url": "https://github.com/<redacted>/tool", "fork": False}]).encode(),
                200,
                {},
            ),
            "https://api.github.com/users/<redacted>/events/public?per_page=30": (
                json.dumps([
                    {"created_at": "2025-05-01T14:22:00Z", "payload": {"commits": [{"author": {"email": "1+<redacted>@users.noreply.github.com"}}]}},
                    {"created_at": "2025-05-01T14:55:00Z", "payload": {}},
                ]).encode(),
                200,
                {},
            ),
            "https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search=<redacted>": (
                b"info:1:1\npub:ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234:1:4096:1700000000::\n"
                b"uid:<redacted>%20Di%20%3C<redacted>%40acme.example%3E:1700000000::\n",
                200,
                {},
            ),
            "https://keys.openpgp.org/pks/lookup?op=index&options=mr&search=<redacted>": (
                b"Bad request", 400, {},
            ),
            "https://gitlab.com/api/v4/users?username=<redacted>": (
                json.dumps([{
                    "id": 42, "username": "<redacted>", "name": "<redacted> Di",
                    "web_url": "https://gitlab.com/<redacted>", "organization": "AcmeCorp",
                    "website_url": "https://acme.example", "public_email": "<redacted>@acme.example",
                    "bio": "same author",
                }]).encode(),
                200,
                {},
            ),
            "https://gitlab.com/api/v4/users/42/projects?per_page=20&order_by=updated_at": (
                json.dumps([{"path_with_namespace": "<redacted>/infra", "web_url": "https://gitlab.com/<redacted>/infra"}]).encode(),
                200,
                {},
            ),
            "https://t.me/s/<redacted>": (
                b'<html><head><title>Telegram: <redacted> Notes</title>'
                b'<meta property="og:description" content="notes by @<redacted>; backup @<redacted>_alt"></head>'
                b'<body><div class="tgme_channel_info_header_title"><redacted> Notes</div>'
                b'<div class="tgme_widget_message_text">Hello from Berlin, ping <redacted>@acme.example '
                b'<a href="https://dev.acme.example/post">post</a></div><script>evil()</script></body></html>',
                200,
                {},
            ),
            "https://www.reddit.com/user/<redacted>/about.json": (
                json.dumps({"data": {"name": "<redacted>", "subreddit": {"title": "<redacted>", "public_description": "sec research"}}}).encode(),
                200,
                {},
            ),
            "https://medium.com/@<redacted>": (
                b"<html><head><title>Just a moment...</title></head><body>Checking your browser...</body></html>",
                200,
                {},
            ),
            "https://pypi.org/user/<redacted>/": (
                b"<html><head><title>Client Challenge</title></head><body>Client Challenge</body></html>",
                200,
                {},
            ),
            "https://habr.com/en/users/<redacted>/": (
                b"<html><head><title>Habr</title></head><body>User not found</body></html>",
                200,
                {},
            ),
            "https://html.duckduckgo.com/html/?q=<redacted>": (
                b'<html><body><div class="result">'
                b'<a class="result__a" href="https://duckduckgo.com/l/?uddg=https%3A%2F%2Ft.me%2Fs%2F<redacted>"><redacted> Notes on Telegram</a>'
                b'<a class="result__snippet">Posts by @<redacted> and contact <redacted>@acme.example</a>'
                b'</div></body></html>',
                200,
                {},
            ),
            "https://private.acme.example/about": (
                b"<html><title>Internal About</title><body>Staff page</body></html>",
                200,
                {},
            ),
            "https://gravatar.com/ef652651f6e5fb2c5884a02d062fa8fa.json": (
                json.dumps({
                    "entry": [{
                        "preferredUsername": "<redacted>",
                        "accounts": [{"username": "<redacted>_x", "shortname": "twitter"}],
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
                json.dumps({"Answer": [{"data": "10 mail.acme.example."}]}).encode(), 200, {},
            ),
            "https://dns.google/resolve?name=acme.example&type=NS": (
                json.dumps({"Answer": [{"data": "ns1.cloudflare.com."}]}).encode(), 200, {},
            ),
            "https://dns.google/resolve?name=acme.example&type=TXT": (
                json.dumps({"Answer": [{"data": "v=spf1 include:_spf.acme.example ~all"}, {"data": "google-site-verification=abc123"}]}).encode(),
                200,
                {},
            ),
            "https://dns.google/resolve?name=acme.example&type=CNAME": (b"{}", 200, {}),
            "https://dev.acme.example": (
                b"<html><script>gtag('config','G-ABCD123456');ym(98765432,'init');</script></html>",
                200,
                {"server": "nginx"},
            ),
        }

        async def mock_fetch(url: str, headers: dict) -> tuple[bytes, int, dict]:
            _ = headers
            return mock_map.get(url, (b"{}", 404, {}))

        git_repo = root / "sample_repo"
        git_repo.mkdir()
        subprocess.run(["git", "init", str(git_repo)], check=True, capture_output=True)
        (git_repo / "README.md").write_text("hi\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(git_repo), "add", "README.md"], check=True, capture_output=True)
        subprocess.run(
            ["git", "-C", str(git_repo), "-c", "user.name=<redacted>", "-c", "user.email=<redacted>@acme.example",
             "commit", "-m", "init", "--date", "2025-05-01T14:00:00+02:00"],
            check=True, capture_output=True,
        )

        root2 = root / "workspace2"
        root2.mkdir()
        case_name = "@<redacted>"
        with OsintGraph(root=root2, case=case_name) as g2:
            g2.set_meta("target", case_name)
            g2.set_meta("scope", "*.acme.example")
            g2.set_meta("opsec_mode", "active")
            g2.set_meta("max_hops", str(DEFAULT_MAX_HOPS))

            async def _run_collectors():
                r_hv = await collect("handle_variants", "@<redacted>", g2, None, opsec="passive", root=root2, case=case_name)
                r_en = await collect("username_enum", "@<redacted>", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_ws = await collect("web_search", "<redacted>", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_fp_tg = await collect("fetch_page", "https://t.me/s/<redacted>", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_fp_blk = await collect("fetch_page", "https://private.acme.example/about", g2, None, opsec="passive", scope="*.acme.example", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_fp_act = await collect("fetch_page", "https://private.acme.example/about", g2, None, opsec="active", scope="*.acme.example", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_fp_ssrf = await collect("fetch_page", "http://127.0.0.1/secret", g2, None, opsec="active", scope="127.0.0.1", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_crt = await collect("crtsh", "acme.example", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_wb = await collect("wayback", "acme.example", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_gh = await collect("github", "@<redacted>", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_gl = await collect("gitlab", "@<redacted>", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_pg = await collect("pgp", "@<redacted>", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_git = await collect("git_local", str(git_repo), g2, None, opsec="passive", root=root2, case=case_name)
                r_gv = await collect("gravatar", "octo@acme.example", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_rd = await collect("rdap", "acme.example", g2, None, opsec="semi-passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_dn = await collect("dns", "acme.example", g2, None, opsec="semi-passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_ht = await collect("http_trackers", "https://dev.acme.example", g2, None, opsec="active", scope="*.acme.example", root=root2, case=case_name, fetch_fn=mock_fetch)
                return (
                    r_hv, r_en, r_ws, r_fp_tg, r_fp_blk, r_fp_act, r_fp_ssrf,
                    r_crt, r_wb, r_gh, r_gl, r_pg, r_git, r_gv, r_rd, r_dn, r_ht,
                )

            out = asyncio.run(_run_collectors())
            r_hv, r_en, r_ws, r_fp_tg, r_fp_blk, r_fp_act, r_fp_ssrf, *rest = out
            assert r_hv["ok"] and "<redacted>_d" in r_hv["detail"]
            assert r_en["ok"] and "[telegram]" in r_en["detail"] and "[reddit]" in r_en["detail"], r_en
            for dead_plat in ("medium", "pypi", "habr"):
                assert f"[{dead_plat}]" not in r_en["detail"], r_en["detail"]
                assert g2.get_entity("profile", f"{dead_plat}:<redacted>") is None
            assert _parse_platform_hit(
                "medium", "https://medium.com/@nobody", "html", 200,
                b"<html><title>404</title><body>Out of nothing, something. Page not found</body></html>",
                "nobody",
            ) is None
            assert r_ws["ok"] and "https://t.me/s/<redacted>" in r_ws["detail"], r_ws
            assert r_fp_tg["ok"] and "Hello from Berlin" in r_fp_tg["detail"] and "evil()" not in r_fp_tg["detail"], r_fp_tg
            assert not r_fp_blk["ok"] and "OPSEC mode (passive)" in r_fp_blk["summary"], r_fp_blk
            assert r_fp_act["ok"] and "Internal About" in r_fp_act["detail"], r_fp_act
            assert not r_fp_ssrf["ok"] and "SSRF guard" in r_fp_ssrf["summary"], r_fp_ssrf
            for r in rest:
                assert r["ok"], r

            assert g2.get_entity("profile", "telegram:<redacted>") is not None
            assert g2.get_entity("username", "<redacted>_alt") is not None
            assert g2.get_entity("pgp_key", "ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234") is not None
            assert g2.get_entity("repo", "<redacted>/infra") is not None

            gh_ent = g2.get_entity("username", "<redacted>")
            assert gh_ent and "@<redacted>" in gh_ent["attrs"].get("aliases", []), gh_ent
            assert gh_ent["attrs"]["hour_histogram"].get("14") == 2, gh_ent
            cf_ip = g2.get_entity("ip", "104.16.10.10")
            assert cf_ip and cf_ip["noise_reason"] == "cdn:cloudflare", cf_ip
            dom_ent = g2.get_entity("domain", "acme.example")
            assert dom_ent and "_spf.acme.example" in dom_ent["attrs"].get("spf_includes", []), dom_ent
            assert g2.get_entity("tracker_id", "G-ABCD123456") is not None
            assert g2.get_entity("tracker_id", "ym:98765432") is not None

            # 7. Critic + per-case dossier export
            ev_rdap_sub = save_evidence(
                b'{"sub":"dev.acme.example"}', source_family="rdap", tier="primary",
                url="https://rdap.org/domain/dev.acme.example", root=root2, case=case_name,
            )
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

            exp = export_all(g2, root2 / "reports", root=root2, slug=case_name)
            assert Path(exp["md"]).name == "osint_dossier_<redacted>.md"
            assert exp["verified"] == 1 and exp["refuted"] == 1 and exp["evidence_bad"] == 0, exp
            md_txt = Path(exp["md"]).read_text(encoding="utf-8")
            assert "## Verified Facts" in md_txt and "**OK**" in md_txt
            parsed_json = json.loads(Path(exp["json"]).read_text(encoding="utf-8"))
            assert len(parsed_json["entities"]) >= 5 and len(parsed_json["relations"]) >= 5
            xml_root = ET.fromstring(Path(exp["graphml"]).read_text(encoding="utf-8"))
            assert xml_root.tag.endswith("graphml")

            tool_out = asyncio.run(run_osint_tool("osint_graph", {"action": "summary"}, root=root2, case=case_name))
            assert "entities=" in tool_out and "VERIFIED" in tool_out, tool_out

            # Verify osint_critic works via run_osint_tool even when session=None
            critic_out = asyncio.run(
                run_osint_tool(
                    "osint_critic",
                    {"relation_id": sub_rel["id"]},
                    root=root2,
                    case=case_name,
                    session=None,
                    stream_fn=fake_critic,
                )
            )
            assert "LLM session required" not in critic_out and "VERIFIED" in critic_out, critic_out

        # Verify _ensure_home_env loads missing QWM_API_KEY from QWM_CONFIG
        env_cfg = root / "osint_test.env"
        env_cfg.write_text("QWM_API_KEY=from-home-env\n", encoding="utf-8")
        keep_key = os.environ.pop("QWM_API_KEY", None)
        keep_cfg = os.environ.get("QWM_CONFIG")
        os.environ["QWM_CONFIG"] = str(env_cfg)
        try:
            _ensure_home_env()
            assert os.environ.get("QWM_API_KEY") == "from-home-env"
        finally:
            os.environ.pop("QWM_API_KEY", None)
            if keep_key is not None:
                os.environ["QWM_API_KEY"] = keep_key
            os.environ.pop("QWM_CONFIG", None) if keep_cfg is None else os.environ.__setitem__("QWM_CONFIG", keep_cfg)

        # 8. Interactive `/osint @<redacted>` autonomous REPL investigation loop (including osint_critic)
        import qwm as _qwm
        repl_dir = root / "repl_case"
        repl_dir.mkdir()
        step_calls: list[list[str]] = []

        async def fake_loop_stream(session, messages, *, tools=None, **kw):
            tool_names = [t["function"]["name"] for t in (tools or [])]
            step_calls.append(tool_names)
            if len(step_calls) == 1:
                assert "osint_collect" in tool_names and "bash" not in tool_names, tool_names
                return Reply("", [{
                    "id": "call1", "type": "function",
                    "function": {
                        "name": "osint_collect",
                        "arguments": json.dumps({"collector": "handle_variants", "target": "@<redacted>"}),
                    },
                }], None, 0.0, 0.0)
            if len(step_calls) == 2:
                return Reply("", [{
                    "id": "call_critic", "type": "function",
                    "function": {"name": "osint_critic", "arguments": "{}"},
                }], None, 0.0, 0.0)
            if len(step_calls) == 3:
                return Reply("", [{
                    "id": "call2", "type": "function",
                    "function": {"name": "osint_dossier", "arguments": json.dumps({"out_dir": "reports"})},
                }], None, 0.0, 0.0)
            return Reply("Breakdown for @<redacted> complete (case <redacted>).", [], None, 0.0, 0.0)

        real_stream = _qwm.stream
        real_sys = _qwm.sys
        fake_stdin = io.StringIO("/osint @<redacted>\n/exit\n")
        fake_stdin.isatty = lambda: False  # type: ignore[method-assign]
        _qwm.stream = fake_loop_stream
        old_stdin = real_sys.stdin
        real_sys.stdin = fake_stdin
        keep_loop_key = os.environ.get("QWM_API_KEY")
        os.environ["QWM_API_KEY"] = "test-key-for-critic"
        loop_buf = io.StringIO()
        try:
            with contextlib.chdir(repl_dir), contextlib.redirect_stdout(loop_buf):
                asyncio.run(_qwm.loop("deepseek-v4.1-flash", auto=True, effort=""))
        finally:
            _qwm.stream = real_stream
            real_sys.stdin = old_stdin
            if keep_loop_key is None:
                os.environ.pop("QWM_API_KEY", None)
            else:
                os.environ["QWM_API_KEY"] = keep_loop_key

        assert "LLM session required" not in loop_buf.getvalue(), loop_buf.getvalue()
        assert len(step_calls) == 4, step_calls
        assert (repl_dir / ".qwm" / "osint" / "<redacted>" / "graph.db").is_file()
        assert (repl_dir / "reports" / "osint_dossier_<redacted>.md").is_file()

        # Verify tools.run forwards osint_* cleanly
        with contextlib.chdir(repl_dir):
            async def _allow_all(_q: str) -> bool:
                return True
            fwd_out = asyncio.run(run_core_tool("osint_graph", {"action": "summary"}, _allow_all, case="<redacted>"))
            assert "entities=" in fwd_out, fwd_out

        # 9. Tool schema, _clean preservation across isolated cases, and OSINT guide
        passive_names = {t["function"]["name"] for t in osint_tool_schemas("passive")}
        assert passive_names == {"osint_collect", "osint_graph", "osint_critic", "osint_dossier", "read_file", "search"}
        assert "bash" not in passive_names and "write_file" not in passive_names and "replace" not in passive_names
        assert "bash" in {t["function"]["name"] for t in osint_tool_schemas("active")}
        assert {t["function"]["name"] for t in osint_tool_schemas("passive", orchestrator=True)} == {"read_file", "osint_graph", "delegate"}

        with contextlib.chdir(repl_dir):
            (repl_dir / ".qwm" / "osint_cache").mkdir(parents=True, exist_ok=True)
            (repl_dir / ".qwm" / "candidates.json").write_text("[]", encoding="utf-8")
            (repl_dir / ".qwm" / "osint_cache" / "cached.json").write_text("{}", encoding="utf-8")
            n_del, _ = _qwm._clean()
            assert n_del == 2
            assert (repl_dir / ".qwm" / "osint" / "<redacted>" / "graph.db").is_file()
            assert list((repl_dir / ".qwm" / "osint" / "<redacted>" / "evidence").glob("*.json"))

        guide = format_osint_guide()
        for needle in ("/osint @<redacted>", "--mode osint", "--osint", "osint_dossier_<slug>.md", "osint_graph_<slug>.graphml", "Gephi", "qwm --clean"):
            assert needle in guide, needle

    print("osint selftest ok")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(prog="python -m qwm.osint")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest()

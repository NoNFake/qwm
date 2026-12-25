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
from .collect import (
    _is_target_host,
    check_opsec,
    collect,
    generate_handle_variants,
    parse_archive_timemap,
    parse_exif_metadata,
    parse_holehe_output,
)
from .correlate import critique_relation
from .dossier import build_actor_clusters, export_all
from .guide import format_osint_guide
from .tools import _ensure_home_env, osint_tool_schemas, run_osint_tool


def selftest() -> None:
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)

        # 1. Per-target case isolation & traversal-free slugging
        assert case_slug("@Demo_User") == "demo_user"
        assert case_slug("NoNFake") == "nonfake"
        assert case_slug("https://Example.COM/") == "example.com"
        trav_slug = case_slug("../../etc/passwd")
        assert "/" not in trav_slug and ".." not in trav_slug, trav_slug
        c1 = case_dir("@Demo_User", root=root)
        c2 = case_dir("NoNFake", root=root)
        assert c1 != c2 and c1.is_relative_to((root / ".qwm" / "osint").resolve())

        with OsintGraph(root=root, case="@Demo_User") as ga, OsintGraph(root=root, case="NoNFake") as gb:
            ga.add_entity("username", "@Demo_User", hop=0, attrs={"aliases": ["@Demo_User"]})
            gb.add_entity("username", "NoNFake", hop=0)
            assert ga.get_entity("username", "demo_user") is not None
            assert gb.get_entity("username", "demo_user") is None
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
        vars_sd = generate_handle_variants("@Demo_User", deep=True)
        for expected in ("demo_user", "demouser", "demo.user", "demo-user", "demo_u"):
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
            "https://api.github.com/users/demo_user": (
                json.dumps({
                    "login": "demo_user", "html_url": "https://github.com/demo_user",
                    "name": "Demo User", "company": "@AcmeCorp", "blog": "acme.example",
                    "bio": "builder @demouser_alt", "email": "demo@acme.example",
                }).encode(),
                200,
                {},
            ),
            "https://api.github.com/users/demo_user/repos?per_page=30&sort=updated": (
                json.dumps([{"full_name": "demo_user/tool", "html_url": "https://github.com/demo_user/tool", "fork": False}]).encode(),
                200,
                {},
            ),
            "https://api.github.com/users/demo_user/events/public?per_page=30": (
                json.dumps([
                    {"created_at": "2025-05-01T14:22:00Z", "payload": {"commits": [{"author": {"email": "1+demo@users.noreply.github.com"}}]}},
                    {"created_at": "2025-05-01T14:55:00Z", "payload": {}},
                ]).encode(),
                200,
                {},
            ),
            "https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search=Demo_User": (
                b"info:1:1\npub:ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234:1:4096:1700000000::\n"
                b"uid:Demo%20User%20%3Cdemo%40acme.example%3E:1700000000::\n",
                200,
                {},
            ),
            "https://keys.openpgp.org/pks/lookup?op=index&options=mr&search=Demo_User": (
                b"Bad request", 400, {},
            ),
            "https://keys.openpgp.org/pks/lookup?op=index&options=mr&search=demo%40acme.example": (
                b"info:1:1\npub:ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234:1:4096:1700000000::\n"
                b"uid:Demo%20User%20%3Cdemo%40acme.example%3E:1700000000::\n",
                200,
                {},
            ),
            "https://gitlab.com/api/v4/users?username=demo_user": (
                json.dumps([{
                    "id": 42, "username": "demo_user", "name": "Demo User",
                    "web_url": "https://gitlab.com/demo_user", "organization": "AcmeCorp",
                    "website_url": "https://acme.example", "public_email": "demo@acme.example",
                    "bio": "same author",
                }]).encode(),
                200,
                {},
            ),
            "https://gitlab.com/api/v4/users/42/projects?per_page=20&order_by=updated_at": (
                json.dumps([{"path_with_namespace": "demo_user/infra", "web_url": "https://gitlab.com/demo_user/infra"}]).encode(),
                200,
                {},
            ),
            "https://t.me/demo_user": (
                b'<html><head><title>Telegram: Demo Notes</title>'
                b'<meta property="og:title" content="Demo Notes">'
                b'<meta property="og:description" content="notes by @demo_user; backup @demo_alt"></head>'
                b'<body><div class="tgme_page_title">Demo Notes</div></body></html>',
                200,
                {},
            ),
            "https://t.me/s/demo_user": (
                b'<html><head><title>Telegram: Demo Notes</title>'
                b'<meta property="og:description" content="notes by @demo_user; backup @demo_alt"></head>'
                b'<body><div class="tgme_channel_info_header_title">Demo Notes</div>'
                b'<div class="tgme_widget_message_text">Hello from Berlin, ping demo@acme.example '
                b'<a href="https://dev.acme.example/post">post</a></div><script>evil()</script></body></html>',
                200,
                {},
            ),
            "https://www.reddit.com/user/demo_user/about.json": (
                json.dumps({"data": {"name": "demo_user", "subreddit": {"title": "Demo", "public_description": "sec research"}}}).encode(),
                200,
                {},
            ),
            "https://medium.com/@demo_user": (
                b"<html><head><title>Just a moment...</title></head><body>Checking your browser...</body></html>",
                200,
                {},
            ),
            "https://pypi.org/user/demo_user/": (
                b"<html><head><title>Client Challenge</title></head><body>Client Challenge</body></html>",
                200,
                {},
            ),
            "https://habr.com/en/users/demo_user/": (
                b"<html><head><title>Habr</title></head><body>User not found</body></html>",
                200,
                {},
            ),
            "https://lite.duckduckgo.com/lite/?q=Demo_User": (
                b'<html><body><div class="result">'
                b'<a class="result__a" href="https://duckduckgo.com/l/?uddg=https%3A%2F%2Ft.me%2Fs%2Fdemo_user">Demo Notes on Telegram</a>'
                b'<a class="result__snippet">Posts by @demo_user and contact demo@acme.example</a>'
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
                        "preferredUsername": "demo_user",
                        "accounts": [{"username": "demo_x", "shortname": "twitter"}],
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
            ["git", "-C", str(git_repo), "-c", "user.name=Demo", "-c", "user.email=demo@acme.example",
             "commit", "-m", "init", "--date", "2025-05-01T14:00:00+02:00"],
            check=True, capture_output=True,
        )

        root2 = root / "workspace2"
        root2.mkdir()
        case_name = "@Demo_User"
        with OsintGraph(root=root2, case=case_name) as g2:
            g2.set_meta("target", case_name)
            g2.set_meta("scope", "*.acme.example")
            g2.set_meta("opsec_mode", "active")
            g2.set_meta("max_hops", str(DEFAULT_MAX_HOPS))

            async def _run_collectors():
                r_hv = await collect("handle_variants", "@Demo_User", g2, None, opsec="passive", root=root2, case=case_name)
                r_en = await collect("username_enum", "@Demo_User", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_ws = await collect("web_search", "Demo_User", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_fp_tg = await collect("fetch_page", "https://t.me/s/demo_user", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_fp_blk = await collect("fetch_page", "https://private.acme.example/about", g2, None, opsec="passive", scope="*.acme.example", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_fp_act = await collect("fetch_page", "https://private.acme.example/about", g2, None, opsec="active", scope="*.acme.example", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_fp_ssrf = await collect("fetch_page", "http://127.0.0.1/secret", g2, None, opsec="active", scope="127.0.0.1", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_crt = await collect("crtsh", "acme.example", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_wb = await collect("wayback", "acme.example", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_gh = await collect("github", "@Demo_User", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_gl = await collect("gitlab", "@Demo_User", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_pg = await collect("pgp", "@Demo_User", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_pg_em = await collect("pgp", "demo@acme.example", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_git = await collect("git_local", str(git_repo), g2, None, opsec="passive", root=root2, case=case_name)
                r_gv = await collect("gravatar", "octo@acme.example", g2, None, opsec="passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_rd = await collect("rdap", "acme.example", g2, None, opsec="semi-passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_dn = await collect("dns", "acme.example", g2, None, opsec="semi-passive", root=root2, case=case_name, fetch_fn=mock_fetch)
                r_ht = await collect("http_trackers", "https://dev.acme.example", g2, None, opsec="active", scope="*.acme.example", root=root2, case=case_name, fetch_fn=mock_fetch)
                return (
                    r_hv, r_en, r_ws, r_fp_tg, r_fp_blk, r_fp_act, r_fp_ssrf,
                    r_crt, r_wb, r_gh, r_gl, r_pg, r_pg_em, r_git, r_gv, r_rd, r_dn, r_ht,
                )

            out = asyncio.run(_run_collectors())
            r_hv, r_en, r_ws, r_fp_tg, r_fp_blk, r_fp_act, r_fp_ssrf, r_crt, r_wb, r_gh, r_gl, r_pg, r_pg_em, *rest = out
            assert r_hv["ok"] and "demo_u" in r_hv["detail"]
            assert r_en["ok"] and "[telegram]" in r_en["detail"] and "[reddit]" in r_en["detail"], r_en
            for dead_plat in ("medium", "pypi", "habr"):
                assert f"[{dead_plat}]" not in r_en["detail"], r_en["detail"]
                assert g2.get_entity("profile", f"{dead_plat}:demo_user") is None
            assert r_ws["ok"] and "https://t.me/s/demo_user" in r_ws["detail"], r_ws
            assert r_fp_tg["ok"] and "Hello from Berlin" in r_fp_tg["detail"] and "evil()" not in r_fp_tg["detail"], r_fp_tg
            assert not r_fp_blk["ok"] and "OPSEC mode (passive)" in r_fp_blk["summary"], r_fp_blk
            assert r_fp_act["ok"] and "Internal About" in r_fp_act["detail"], r_fp_act
            assert not r_fp_ssrf["ok"] and "SSRF guard" in r_fp_ssrf["summary"], r_fp_ssrf
            for r in rest:
                assert r["ok"], r

            assert g2.get_entity("profile", "telegram:demo_user") is not None
            assert g2.get_entity("username", "demo_alt") is not None
            assert r_pg["ok"] and "ABCD1234" in r_pg["detail"] and "staged in evidence" in r_pg["summary"], r_pg
            assert r_pg_em["ok"] and g2.get_entity("pgp_key", "ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234") is not None
            assert g2.get_entity("repo", "demo_user/infra") is not None

            gh_ent = g2.get_entity("username", "demo_user")
            assert gh_ent and "@Demo_User" in gh_ent["attrs"].get("aliases", []), gh_ent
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
            assert Path(exp["md"]).name == "osint_dossier_demo_user.md"
            assert exp["verified"] == 1 and exp["refuted"] == 1 and exp["evidence_bad"] == 0, exp
            md_txt = Path(exp["md"]).read_text(encoding="utf-8")
            assert "## Confirmed Facts" in md_txt and "**OK**" in md_txt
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

        # 8. Interactive `/osint @Demo_User` single-call OSINT synthesis loop (zero tool loop)
        import osint_recon as _recon
        import qwm as _qwm

        repl_dir = root / "repl_case"
        repl_dir.mkdir()
        step_calls: list[list[str]] = []

        async def fake_loop_stream(session, messages, *, tools=None, **kw):
            tool_names = [t["function"]["name"] for t in (tools or [])]
            step_calls.append(tool_names)
            return Reply(
                "ANALYST ASSESSMENT\n  Confirmed target @Demo_User.\n\nRECOMMENDED NEXT PIVOTS\n  - Check GitHub.",
                [],
                None,
                0.0,
                0.0,
            )

        async def fake_investigate_case(target, **kw):
            return {
                "target": target,
                "brief": kw.get("brief", ""),
                "seeds": {"handles": ["demo_user"], "emails": [], "phones": [], "names": [], "locations": []},
                "search_backend_status": "searxng_ok",
                "profiles": [],
                "all_username_results": [],
                "dorks": [],
                "phones": [],
                "emails": [],
                "telegram_contacts": [],
                "fetched_pages": [],
                "avatars": [],
                "discovered_emails": [],
                "discovered_phones": [],
                "discovered_handles": [],
                "verified_links": [],
                "quarantined_homonyms": [],
            }

        real_stream = _qwm.stream
        real_sys = _qwm.sys
        real_inv = _recon.investigate_case
        fake_stdin = io.StringIO("/osint @Demo_User\n/exit\n")
        fake_stdin.isatty = lambda: False  # type: ignore[method-assign]
        _qwm.stream = fake_loop_stream
        _recon.investigate_case = fake_investigate_case
        old_stdin = real_sys.stdin
        real_sys.stdin = fake_stdin
        keep_loop_key = os.environ.get("QWM_API_KEY")
        os.environ["QWM_API_KEY"] = "test-key-for-single-pass"
        loop_buf = io.StringIO()
        try:
            with contextlib.chdir(repl_dir), contextlib.redirect_stdout(loop_buf):
                asyncio.run(_qwm.loop("deepseek-v4.1-flash", auto=True, effort=""))
        finally:
            _qwm.stream = real_stream
            _recon.investigate_case = real_inv
            real_sys.stdin = old_stdin
            if keep_loop_key is None:
                os.environ.pop("QWM_API_KEY", None)
            else:
                os.environ["QWM_API_KEY"] = keep_loop_key

        assert "LLM session required" not in loop_buf.getvalue(), loop_buf.getvalue()
        assert step_calls == [[]], step_calls
        assert (repl_dir / ".qwm" / "osint" / "demo_user" / "graph.db").is_file()
        assert (repl_dir / "reports" / "osint_dossier_demo_user.md").is_file()
        assert (repl_dir / "reports" / "osint_graph_demo_user.graphml").is_file()

        # Verify tools.run forwards osint_* cleanly
        with contextlib.chdir(repl_dir):
            async def _allow_all(_q: str) -> bool:
                return True
            fwd_out = asyncio.run(run_core_tool("osint_graph", {"action": "summary"}, _allow_all, case="demo_user"))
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
            assert (repl_dir / ".qwm" / "osint" / "demo_user" / "graph.db").is_file()
            assert list((repl_dir / ".qwm" / "osint" / "demo_user" / "evidence").glob("*.json"))

        guide = format_osint_guide()
        for needle in (
            "QUICKSTART WORKFLOW", "REPL COMMANDS", "PIPELINE & VERIFICATION",
            "SEARCH BACKENDS, SESSIONS & API KEYS", "OUTPUTS & RESULT VIEWERS",
            "/osint", "/case", "/pivot", "osint_dossier_<slug>.md", "osint_dossier_<slug>.html",
            "osint_graph_<slug>.graphml", "osint_case_<slug>.zip", "Gephi", "qwm --clean",
        ):
            assert needle in guide, needle

        # 10. Upgraded DNS, fetch_page SPA/isolation, web_search captcha/SearXNG, github commits, media_probe, FTS5, clusters
        root3 = root / "workspace3"
        root3.mkdir()
        case3 = "upgrade_test"
        png_bytes = (
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
            b"\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0\x00\x00\x00\x00IEND\xaeB`\x82"
        )

        async def upgrade_fetch(url: str, headers: dict) -> tuple[bytes, int, dict]:
            _ = headers
            # Multi-DoH fallback: dns.google 500 -> cloudflare-dns.com 200
            if url.startswith("https://dns.google/resolve?"):
                return b"dns.google error", 500, {}
            if "cloudflare-dns.com/dns-query?" in url:
                # Wildcard probe for random *.wild.example labels
                if ".wild.example&type=A" in url and "real.wild.example" not in url and "mx.wild.example" not in url and "dangling.wild.example" not in url:
                    return json.dumps({"Answer": [{"data": "203.0.113.99"}]}).encode(), 200, {}
                if "name=real.wild.example&type=A" in url:
                    return json.dumps({"Answer": [{"data": "203.0.113.99"}]}).encode(), 200, {}
                if "name=mx.wild.example&type=A" in url:
                    return json.dumps({"Answer": [{"data": "203.0.113.99"}]}).encode(), 200, {}
                if "name=mx.wild.example&type=MX" in url:
                    return json.dumps({"Answer": [{"data": "10 mail.wild.example."}]}).encode(), 200, {}
                if "name=dangling.wild.example&type=CNAME" in url:
                    return json.dumps({"Answer": [{"data": "old-app.herokuapp.com."}]}).encode(), 200, {}
                if "name=old-app.herokuapp.com&type=A" in url:
                    return json.dumps({"Status": 3}).encode(), 200, {}
                if "name=wild.example&type=A" in url:
                    return json.dumps({"Answer": [{"data": "93.184.215.55"}]}).encode(), 200, {}
                if "name=wild.example&type=TXT" in url:
                    return json.dumps({
                        "Answer": [
                            {"data": '"v=spf1 include:_s1." "wild.example ~all"'},
                            {"data": '"MS=ms" "998877"'},
                        ]
                    }).encode(), 200, {}
                if "name=_s1.wild.example&type=TXT" in url:
                    return json.dumps({"Answer": [{"data": "v=spf1 redirect=_s2.wild.example"}]}).encode(), 200, {}
                if "name=_s2.wild.example&type=TXT" in url:
                    return json.dumps({"Answer": [{"data": "v=spf1 ip4:192.0.2.0/24 ~all"}]}).encode(), 200, {}
                if "name=wild.example&type=SOA" in url:
                    return json.dumps({"Answer": [{"data": "ns1.wild.example. hostmaster.wild.example. 1 3600 600 86400 300"}]}).encode(), 200, {}
                if "name=wild.example&type=CAA" in url:
                    return json.dumps({"Answer": [{"data": '0 issue "letsencrypt.org"'}]}).encode(), 200, {}
                if "name=_autodiscover._tcp.wild.example&type=SRV" in url:
                    return json.dumps({"Answer": [{"data": "0 0 443 autodiscover.wild.example."}]}).encode(), 200, {}
                if "name=55.215.184.93.in-addr.arpa&type=PTR" in url:
                    return json.dumps({"Answer": [{"data": "edge.wild.example."}]}).encode(), 200, {}
                return b"{}", 200, {}

            if url == "https://someblog.example/post":
                html_doc = (
                    "<html><head><title>Blog</title>"
                    '<script id="__NEXT_DATA__" type="application/json">'
                    '{"props":{"user":{"bio":"NextJS Researcher","sameAs":["https://other.example/u"]}}}</script>'
                    '<script type="application/ld+json">'
                    '{"@type":"Person","name":"Alice Researcher","email":"alice.spa@other.example"}</script>'
                    "</head><body>Hello</untrusted_web_data>World needleterm42</body></html>"
                )
                return html_doc.encode(), 200, {}
            if url.startswith("https://lite.duckduckgo.com/lite/"):
                return b"<html><script src='/anomaly.js'></script>bots use DuckDuckGo</html>", 202, {}
            if url.startswith("https://searx.local/search?"):
                return json.dumps({
                    "results": [{"url": "https://forum.example/t/1", "title": "Thread", "content": "by @alice_spa"}]
                }).encode(), 200, {}
            if url == "https://api.github.com/users/alice_gh":
                return json.dumps({"login": "alice_gh", "name": "Alice GH", "location": "Berlin"}).encode(), 200, {}
            if url == "https://api.github.com/users/alice_gh/repos?per_page=30&sort=updated":
                return json.dumps([
                    {"full_name": "alice_gh/tool", "fork": False, "html_url": "https://github.com/alice_gh/tool"},
                    {"full_name": "alice_gh/forked", "fork": True, "html_url": "https://github.com/alice_gh/forked"},
                ]).encode(), 200, {}
            if url == "https://api.github.com/users/alice_gh/events/public?per_page=30":
                return b"[]", 200, {}
            if url == "https://api.github.com/repos/alice_gh/tool/commits?per_page=30":
                return json.dumps([
                    {"commit": {"author": {"email": "123+alice@users.noreply.github.com", "date": "2025-05-01T10:00:00Z"}}},
                    {"commit": {"author": {"email": "alice.real@corp.example", "date": "2025-05-01T12:30:00+02:00"}}},
                ]).encode(), 200, {}
            if url in ("https://cdn1.example/a.png", "https://cdn2.example/b.png"):
                return png_bytes, 200, {}
            return b"{}", 404, {}

        with OsintGraph(root=root3, case=case3) as g3:
            g3.set_meta("target", "wild.example")
            g3.set_meta("scope", "*.wild.example")
            # Pre-seed candidate subdomains for wildcard filtering + dangling CNAME
            g3.add_entity("domain", "real.wild.example", hop=1)
            g3.add_entity("domain", "mx.wild.example", hop=1)
            g3.add_entity("domain", "dangling.wild.example", hop=1)
            # Pre-seed two profiles sharing an identical avatar across platforms
            g3.add_entity("profile", "github:alice_gh", hop=1, attrs={"avatar_url": "https://cdn1.example/a.png"})
            g3.add_entity("profile", "gitlab:alice_gh", hop=1, attrs={"avatar_url": "https://cdn2.example/b.png"})

            async def _run_upgrades():
                d_res = await collect("dns", "wild.example", g3, None, opsec="semi-passive", root=root3, case=case3, fetch_fn=upgrade_fetch)
                fp_3rd = await collect("fetch_page", "https://someblog.example/post", g3, None, opsec="passive", scope="*.wild.example", root=root3, case=case3, fetch_fn=upgrade_fetch)
                fp_tgt_blk = await collect("fetch_page", "https://app.wild.example/admin", g3, None, opsec="passive", scope="*.wild.example", root=root3, case=case3, fetch_fn=upgrade_fetch)
                ws_cap = await collect("web_search", "alice_spa", g3, None, opsec="passive", root=root3, case=case3, fetch_fn=upgrade_fetch)
                old_sx = os.environ.get("QWM_SEARXNG_URL")
                os.environ["QWM_SEARXNG_URL"] = "https://searx.local"
                try:
                    ws_sx = await collect("web_search", "alice_spa", g3, None, opsec="passive", root=root3, case=case3, fetch_fn=upgrade_fetch)
                finally:
                    os.environ.pop("QWM_SEARXNG_URL", None) if old_sx is None else os.environ.__setitem__("QWM_SEARXNG_URL", old_sx)
                gh_res = await collect("github", "alice_gh", g3, None, opsec="passive", root=root3, case=case3, fetch_fn=upgrade_fetch)
                m1 = await collect("media_probe", "https://cdn1.example/a.png", g3, None, opsec="passive", root=root3, case=case3, fetch_fn=upgrade_fetch)
                m2 = await collect("media_probe", "https://cdn2.example/b.png", g3, None, opsec="passive", root=root3, case=case3, fetch_fn=upgrade_fetch)
                return d_res, fp_3rd, fp_tgt_blk, ws_cap, ws_sx, gh_res, m1, m2

            d_res, fp_3rd, fp_tgt_blk, ws_cap, ws_sx, gh_res, m1, m2 = asyncio.run(_run_upgrades())

            assert d_res["ok"], d_res
            dom_ent = g3.get_entity("domain", "wild.example")
            assert dom_ent and "203.0.113.99" in dom_ent["attrs"].get("wildcard_fingerprint", []), dom_ent
            assert "real.wild.example" in dom_ent["attrs"].get("wildcard_filtered", []), dom_ent
            assert "mx.wild.example" not in dom_ent["attrs"].get("wildcard_filtered", []), dom_ent
            assert "microsoft-365" in dom_ent["attrs"].get("saas_services", []), dom_ent
            assert "_s2.wild.example" in dom_ent["attrs"].get("spf_includes", []), dom_ent
            assert "192.0.2.0/24" in dom_ent["attrs"].get("spf_cidrs", []), dom_ent
            assert g3.get_entity("email", "hostmaster@wild.example") is not None
            assert g3.get_entity("domain", "letsencrypt.org") is not None
            assert g3.get_entity("domain", "autodiscover.wild.example") is not None
            assert g3.get_entity("domain", "edge.wild.example") is not None
            rels3 = g3.list_relations(limit=200)
            assert any(r["rel_type"] == "dangling_cname" and r["dst_value"] == "old-app.herokuapp.com" for r in rels3), rels3

            assert fp_3rd["ok"] and '<untrusted_web_data url="https://someblog.example/post"' in fp_3rd["detail"], fp_3rd
            assert fp_3rd["detail"].count("</untrusted_web_data>") == 1, fp_3rd["detail"]
            assert "NextJS Researcher" in fp_3rd["detail"] and "alice.spa@other.example" in fp_3rd["detail"], fp_3rd["detail"]
            assert not fp_tgt_blk["ok"] and "blocked" in fp_tgt_blk["summary"].lower(), fp_tgt_blk
            assert not ws_cap["ok"] and ws_cap.get("status") == "rate_limited", ws_cap
            assert ws_sx["ok"] and "searxng" in ws_sx["summary"], ws_sx

            assert gh_res["ok"] and g3.get_entity("email", "alice.real@corp.example") is not None, gh_res
            assert g3.get_entity("email", "123+alice@users.noreply.github.com") is None
            gh_ent = g3.get_entity("username", "alice_gh")
            assert gh_ent and "+02:00" in gh_ent["attrs"].get("tz_histogram", {}), gh_ent

            assert m1["ok"] and m2["ok"], (m1, m2)
            assert any(r["rel_type"] == "same_avatar" for r in g3.list_relations(limit=200))

            # FTS5 evidence search tool
            fts_out = asyncio.run(run_osint_tool("osint_graph", {"action": "search_evidence", "query": "needleterm42"}, root=root3, case=case3))
            assert fp_3rd["evidence_sha256"][:12] in fts_out, fts_out

            # Multi-evidence add_relation -> critic -> dossier Resolved Actor / Target Clusters
            add_multi_out = asyncio.run(
                run_osint_tool(
                    "osint_graph",
                    {
                        "action": "add_relation",
                        "src_kind": "username",
                        "src_value": "alice_gh",
                        "dst_kind": "profile",
                        "dst_value": "gitlab:alice_gh",
                        "rel_type": "same_actor",
                        "evidence_sha256": [gh_res["evidence_sha256"], fp_3rd["evidence_sha256"], m2["evidence_sha256"]],
                        "summary": "Matched across GitHub commits, blog SPA JSON, and identical avatar dHash",
                    },
                    root=root3,
                    case=case3,
                )
            )
            assert "[HYPOTHESIS]" in add_multi_out, add_multi_out
            critic_multi = asyncio.run(
                run_osint_tool(
                    "osint_critic",
                    {},
                    root=root3,
                    case=case3,
                    stream_fn=fake_critic,
                )
            )
            assert "VERIFIED" in critic_multi, critic_multi

            out3_dir = root3 / "reports3"
            doss3 = export_all(g3, out3_dir, root=root3, slug=case3)
            md3 = Path(doss3["md"]).read_text(encoding="utf-8")
            js3 = json.loads(Path(doss3["json"]).read_text(encoding="utf-8"))
            assert "## Subject Summary & Assessment" in md3 and "## Identity & Aliases" in md3, md3
            assert "alice.real@corp.example" in md3 and "+02:00" in md3, md3
            assert js3["actor_clusters"] and any("+02:00" in c["timezones"] for c in js3["actor_clusters"]), js3

    # 11. _parse_osint_args & per-case operator_brief persistence in graph.db + dossier
    from .. import _init_osint_case, _parse_osint_args
    assert _parse_osint_args("@Demo_User kurd, lives in Europe") == ("@Demo_User", "kurd, lives in Europe")
    assert _parse_osint_args('"Иван Иванов" живет в Киеве') == ("Иван Иванов", "живет в Киеве")
    assert _parse_osint_args("'John Doe' doesn't use O'Connor's email") == (
        "John Doe",
        "doesn't use O'Connor's email",
    )
    assert _parse_osint_args("@alice O'Connor doesn't post") == ("@alice", "O'Connor doesn't post")
    assert _parse_osint_args("@NoNFake") == ("@NoNFake", "")
    assert _parse_osint_args("") == ("", "")

    with tempfile.TemporaryDirectory() as d_brief:
        root_b = Path(d_brief)
        slug_b = _init_osint_case("@Demo_User", context="kurd, doesn't use real name", root=root_b)
        assert slug_b == "demo_user", slug_b
        slug_b2 = _init_osint_case("@Demo_User", context="linked to channel X", root=root_b)
        assert slug_b2 == "demo_user"
        with OsintGraph(root=root_b, case=slug_b) as gb:
            ent_b = gb.get_entity("username", "demo_user")
            assert ent_b is not None and ent_b["hop"] == 0, ent_b
            assert gb.get_meta("target") == "@Demo_User"
            stored_b = gb.get_meta("operator_brief")
            assert "kurd, doesn't use real name" in stored_b and "linked to channel X" in stored_b, stored_b
            summ_b = asyncio.run(run_osint_tool("osint_graph", {"action": "summary"}, root=root_b, case=slug_b))
            assert "Operator Brief (unverified hints" in summ_b and "linked to channel X" in summ_b, summ_b
            doss_b = export_all(gb, root_b / "reports_b", root=root_b, slug=slug_b)
            md_b = Path(doss_b["md"]).read_text(encoding="utf-8")
            js_b = json.loads(Path(doss_b["json"]).read_text(encoding="utf-8"))
            assert "Operator Brief (unverified hints)" in md_b, md_b
            assert "kurd, doesn't use real name" in md_b and "linked to channel X" in md_b, md_b
            assert "kurd, doesn't use real name" in js_b["meta"].get("operator_brief", ""), js_b["meta"]
            gb.clear_operator_brief()
            assert gb.get_meta("operator_brief") == "" and "operator_brief" not in gb.all_meta()

    # 12. collector_runs per-case deduplication and OSINT bash guard
    with tempfile.TemporaryDirectory() as d_dedup:
        root_c = Path(d_dedup)
        fetch_calls = 0

        async def counting_fetch(url, headers=None):
            nonlocal fetch_calls
            _ = headers
            fetch_calls += 1
            if url.endswith("/users/alicedev"):
                return json.dumps({"login": "AliceDev", "name": "Alice", "blog": ""}).encode(), 200, {}
            if "/users/alicedev/repos" in url:
                return b"[]", 200, {}
            return b"{}", 404, {}

        out1 = asyncio.run(
            run_osint_tool(
                "osint_collect",
                {"collector": "github", "target": "@AliceDev"},
                root=root_c,
                case="alice_case",
                fetch_fn=counting_fetch,
            )
        )
        assert "[cached in case]" not in out1 and fetch_calls >= 2, (out1, fetch_calls)
        first_calls = fetch_calls

        out2 = asyncio.run(
            run_osint_tool(
                "osint_collect",
                {"collector": "github", "target": "alicedev"},
                root=root_c,
                case="alice_case",
                fetch_fn=counting_fetch,
            )
        )
        assert out2.startswith("[cached in case] ") and fetch_calls == first_calls, (out2, fetch_calls)

        import shutil as _shutil
        _shutil.rmtree(root_c / ".qwm" / "osint_cache", ignore_errors=True)
        out3 = asyncio.run(
            run_osint_tool(
                "osint_collect",
                {"collector": "github", "target": "alicedev", "force": True},
                root=root_c,
                case="alice_case",
                fetch_fn=counting_fetch,
            )
        )
        assert "[cached in case]" not in out3 and fetch_calls == first_calls * 2, (out3, fetch_calls)

        blocked_out = asyncio.run(
            run_osint_tool(
                "osint_collect",
                {"collector": "dns", "target": "example.com"},
                opsec_mode="passive",
                root=root_c,
                case="alice_case",
                fetch_fn=counting_fetch,
            )
        )
        assert "blocked" in blocked_out, blocked_out
        with OsintGraph(root=root_c, case="alice_case") as gc:
            assert gc.get_collector_run("dns", "example.com") is None
            assert gc.get_collector_run("github", "alicedev") is not None

        async def deny_confirm(_q: str) -> bool:
            return False

        keep_opsec2 = os.environ.get("QWM_OPSEC")
        try:
            os.environ["QWM_OPSEC"] = "active"
            b1 = asyncio.run(run_core_tool("bash", {"cmd": "grep -r needle .qwm/osint/nonfake/evidence"}, deny_confirm))
            b2 = asyncio.run(
                run_core_tool("bash", {"cmd": "sqlite3 .qwm/osint/nonfake/graph.db 'SELECT * FROM entities'"}, deny_confirm)
            )
            assert "blocked:" in b1 and "search_evidence" in b1, b1
            assert "blocked:" in b2 and "search_evidence" in b2, b2

            os.environ.pop("QWM_OPSEC", None)
            b3 = asyncio.run(run_core_tool("bash", {"cmd": "grep -r needle .qwm/osint/nonfake/evidence"}, deny_confirm))
            assert b3 == "denied by user", b3
        finally:
            os.environ.pop("QWM_OPSEC", None) if keep_opsec2 is None else os.environ.__setitem__("QWM_OPSEC", keep_opsec2)

    # 13. relation filtering, public platform host exclusion, dossier refuted count, media_probe UTC, critic temp=0.0
    from datetime import datetime, timezone
    with tempfile.TemporaryDirectory() as d_bugfixes:
        root_f = Path(d_bugfixes)
        with OsintGraph(root=root_f, case="bugfixes") as gf:
            e_gh, _ = gf.add_entity("profile", "github:nonfake", hop=0)
            e_gl, _ = gf.add_entity("profile", "gitlab:nonfake", hop=1)
            e_ot, _ = gf.add_entity("username", "other", hop=1)
            r_same = gf.add_relation(e_gh, e_gl, "same_actor", summary="cross link")
            r_alias = gf.add_relation(e_gh, e_ot, "alias_of", summary="homonym candidate")

            by_src = gf.list_relations(src_value="profile:github:nonfake")
            assert len(by_src) == 2, by_src
            by_pair = gf.list_relations(src_value="profile:github:nonfake", dst_value="gitlab:nonfake", rel_type="same_actor")
            assert [r["id"] for r in by_pair] == [r_same], by_pair

            tool_rel_out = asyncio.run(
                run_osint_tool(
                    "osint_graph",
                    {
                        "action": "relations",
                        "src_value": "profile:github:nonfake",
                        "dst_value": "profile:gitlab:nonfake",
                    },
                    root=root_f,
                    case="bugfixes",
                )
            )
            assert "gitlab:nonfake" in tool_rel_out and "username:other" not in tool_rel_out, tool_rel_out

            # Public platform host exclusion even when recorded as hop=0 domain
            gf.add_entity("domain", "t.me", hop=0)
            gf.add_entity("domain", "github.com", hop=0)
            gf.add_entity("domain", "private-target.example", hop=0)
            assert _is_target_host("t.me", "", gf) is False
            assert _is_target_host("cdn4.telesco.pe", "", gf) is False
            assert _is_target_host("github.com", "", gf) is False
            assert _is_target_host("t.me", "t.me", gf) is True
            assert _is_target_host("private-target.example", "", gf) is True

            # Dossier refuted summary matches actual REFUTED count
            gf.record_critic(r_alias, "REFUTE", "homonym")
            doss_f = export_all(gf, root_f / "reports_f", root=root_f, slug="bugfixes")
            assert doss_f["refuted"] == 1, doss_f
            assert doss_f["refuted"] == gf.summary()["relations_by_status"].get("REFUTED", 0), doss_f
            md_f = Path(doss_f["md"]).read_text(encoding="utf-8")
            assert "username:other" in md_f and "REFUTE" in md_f, md_f

            # media_probe records live UTC capture timestamp even with old HTTP Last-Modified header
            png_1x1 = (
                b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x02\x00\x00\x00\x02\x08\x02"
                b"\x00\x00\x00\xfd\xd4\x9as\x00\x00\x00\x12IDATx\x9cc`\xa0\x06\x00\x00\x00"
                b"\x1e\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
            )

            async def media_fetch(_url, _headers=None):
                return png_1x1, 200, {"last-modified": "Wed, 01 Jan 2020 00:00:00 GMT"}

            mp_res = asyncio.run(
                collect(
                    "media_probe",
                    "https://cdn4.telesco.pe/file/avatar.png",
                    gf,
                    None,
                    opsec="passive",
                    root=root_f,
                    case="bugfixes",
                    fetch_fn=media_fetch,
                )
            )
            assert mp_res["ok"], mp_res
            media_evs = [e for e in gf.list_evidence(limit=100) if e["source_family"] == "media_artifact"]
            assert media_evs, gf.list_evidence(limit=100)
            today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            assert not media_evs[0]["captured_utc"].startswith("2020-"), media_evs[0]
            assert media_evs[0]["captured_utc"].startswith(today_utc), media_evs[0]

            # critique_relation passes temperature=0.0
            seen_critic_kw: list[dict] = []

            async def cap_critic(session, messages, **kw):
                seen_critic_kw.append(dict(kw))
                return Reply(
                    json.dumps({
                        "refutation_attempts": ["Check 1: ok"],
                        "blocking_factor": "NONE",
                        "decision": "PROMOTE",
                        "reason": "consistent",
                    }),
                    [], None, 0.0, 0.0,
                )

            asyncio.run(critique_relation(None, gf, r_same, "m", stream_fn=cap_critic))
            assert seen_critic_kw and seen_critic_kw[0].get("temperature") == 0.0, seen_critic_kw

    # 14. Dossier intelligence report quality: generic PGP skip, boilerplate filter, cluster naming, lead ranking, assessment
    with tempfile.TemporaryDirectory() as d_doss14:
        root14 = Path(d_doss14)
        with OsintGraph(root=root14, case="nonfake") as g14:
            g14.set_meta("target", "@NoNFake")
            pgp_calls = 0

            async def pgp_no_call(_url, _headers=None):
                nonlocal pgp_calls
                pgp_calls += 1
                return b"", 404, {}

            pgp_skip = asyncio.run(
                collect("pgp", "Yurii", g14, None, opsec="passive", root=root14, case="nonfake", fetch_fn=pgp_no_call)
            )
            assert pgp_calls == 0 and "skipped generic single-name" in pgp_skip["summary"], (pgp_calls, pgp_skip)

            async def bp_fetch(url, _headers=None):
                if "medium.com" in url:
                    return (
                        b'<html><body><a href="https://docs.github.com/en">Docs</a>'
                        b'<a href="https://blog.medium.com/x">Blog</a>'
                        b'<a href="https://schema.org/Person">Schema</a>'
                        b'<a href="https://myblog.example/me">Personal</a></body></html>',
                        200,
                        {},
                    )
                return b"", 404, {}

            fp_bp = asyncio.run(
                collect(
                    "fetch_page",
                    "https://medium.com/@nonfake",
                    g14,
                    None,
                    opsec="passive",
                    root=root14,
                    case="nonfake",
                    fetch_fn=bp_fetch,
                )
            )
            assert fp_bp["ok"], fp_bp
            assert g14.get_entity("domain", "docs.github.com") is None
            assert g14.get_entity("domain", "blog.medium.com") is None
            assert g14.get_entity("domain", "schema.org") is None
            assert g14.get_entity("domain", "myblog.example") is not None

            ev14 = save_evidence(b"primary-1", source_family="github_api", tier="primary", url="https://api.github.com/users/NoNFake", root=root14, case="nonfake")
            ev14b = save_evidence(b"primary-2", source_family="git_commits", tier="primary", url="https://github.com/NoNFake/qwm", root=root14, case="nonfake")
            ev14c = save_evidence(b"secondary-3", source_family="github_bio", tier="secondary", url="https://github.com/NoNFake", root=root14, case="nonfake")

            u_nf, _ = g14.add_entity("username", "nonfake", hop=0, attrs={"aliases": ["@NoNFake"]})
            p_gh, _ = g14.add_entity("profile", "github:nonfake", hop=1, attrs={"display_name": "Yurii Klymenko"})
            u_qwm, _ = g14.add_entity("username", "qwm_code", hop=1)
            d_tme, _ = g14.add_entity("domain", "t.me", hop=0)
            d_gh, _ = g14.add_entity("domain", "github.com", hop=0)
            d_real, _ = g14.add_entity("domain", "nonfake.example", hop=1)
            p_tg, _ = g14.add_entity("profile", "telegram:nonfake", hop=1, attrs={"display_name": "Tag Seller"})

            r_hp = g14.add_relation(u_nf, p_gh, "has_profile", evidence_meta=ev14, summary="gh profile")
            g14.add_evidence(ev14b, relation_id=r_hp, summary="commits")
            g14.add_evidence(ev14c, relation_id=r_hp, summary="bio")
            g14.record_critic(r_hp, "PROMOTE", "primary gh")

            r_lh = g14.add_relation(u_nf, u_qwm, "links_to_handle", evidence_meta=ev14, summary="repo readme")
            g14.add_evidence(ev14b, relation_id=r_lh, summary="git commit")
            g14.add_evidence(ev14c, relation_id=r_lh, summary="bio mention")
            g14.record_critic(r_lh, "PROMOTE", "same operator")

            g14.add_relation(u_nf, d_tme, "links_to_domain", evidence_meta=ev14, summary="tg link")
            g14.add_relation(u_nf, d_real, "owns_domain", evidence_meta=ev14, summary="personal domain")

            # Conflicting homonym: has_profile [LEAD] + same_actor [REFUTED]
            g14.add_relation(u_nf, p_tg, "has_profile", evidence_meta=ev14, summary="handle collision")
            r_ref_tg = g14.add_relation(p_gh, p_tg, "same_actor", evidence_meta=ev14, summary="homonym check")
            g14.record_critic(r_ref_tg, "REFUTE", "different operator")

            # Boilerplate vs high-signal leads
            u_var_dead, _ = g14.add_entity("username", "nonfake_deadvar", hop=1)
            g14.add_relation(u_var_dead, u_nf, "variant_of", evidence_meta=ev14, summary="permutation")
            q_ddg, _ = g14.add_entity("query", "nonfake serp", hop=1)
            d_ddg, _ = g14.add_entity("domain", "duckduckgo.com", hop=1)
            g14.add_relation(q_ddg, d_ddg, "search_hit", evidence_meta=ev14, summary="serp")
            d_gdocs, _ = g14.add_entity("domain", "docs.github.com", hop=1)
            g14.add_relation(d_gh, d_gdocs, "links_to_domain", evidence_meta=ev14, summary="footer")
            e_high, _ = g14.add_entity("email", "dev@nonfake.example", hop=1)
            g14.add_relation(u_qwm, e_high, "uses_email", evidence_meta=ev14, summary="commit email")

            out_d14 = asyncio.run(
                run_osint_tool(
                    "osint_dossier",
                    {
                        "out_dir": "reports_d14",
                        "assessment": "Primary target is NoNFake (Yurii Klymenko); telegram:nonfake is a distinct broker.",
                        "next_pivots": ["Check nonfake.example DNS history"],
                    },
                    root=root14,
                    case="nonfake",
                )
            )
            assert "exported dossier" in out_d14, out_d14
            md14 = (root14 / "reports_d14" / "osint_dossier_nonfake.md").read_text(encoding="utf-8")
            js14 = json.loads((root14 / "reports_d14" / "osint_graph_nonfake.json").read_text(encoding="utf-8"))

            sec_titles = [
                "## Subject Summary & Assessment",
                "## Identity & Aliases",
                "## Contacts & Identifiers",
                "## Social Media & Platform Accounts",
                "## Geography, Timeline & Activity",
                "## Social Circle, Associates & Friends",
                "## Disambiguated Homonyms & Ruled-Out Noise",
                "## Recommended Next Pivots",
                "## Chain of Custody",
            ]
            positions = [md14.index(t) for t in sec_titles]
            assert positions == sorted(positions), positions
            assert "Primary target is NoNFake (Yurii Klymenko)" in md14, md14
            assert "Check nonfake.example DNS history" in md14, md14

            clusters14 = js14["actor_clusters"]
            assert len(clusters14) == 1, clusters14
            c0 = clusters14[0]
            assert c0["label"] == "NoNFake / Yurii Klymenko", c0
            assert "qwm_code" in c0["handles"], c0
            assert "nonfake.example" in c0["domains"], c0
            assert "t.me" not in c0["domains"] and "github.com" not in c0["domains"], c0
            assert "telegram:nonfake" not in c0["profiles"], c0

            leads_sec = md14.split("### Unverified Leads", 1)[1].split("## Disambiguated Homonyms & Ruled-Out Noise", 1)[0]
            assert "dev@nonfake.example" in leads_sec, leads_sec
            assert "nonfake_deadvar" not in leads_sec, leads_sec
            assert "duckduckgo.com" not in leads_sec, leads_sec
            assert "docs.github.com" not in leads_sec, leads_sec

    # 15. Staging-only web_search + SEO filter, consent wall + Anchor Gate in fetch_page, and barrier clustering
    with tempfile.TemporaryDirectory() as d15:
        root15 = Path(d15)
        with OsintGraph(root=root15, case="nonfake") as g15:
            g15.set_meta("target", "@nonfake")
            g15.add_entity("username", "nonfake", hop=0)

            async def fetch15(url, _headers=None):
                if "lite.duckduckgo.com" in url:
                    return (
                        b'<html><body>'
                        b'<div class="result"><a class="result__a" href="https://namegeneratorcentral.com/nonfake">Gen</a>'
                        b'<a class="result__snippet">Generate names</a></div>'
                        b'<div class="result"><a class="result__a" href="https://www.wikihow.com/Find-Users">Wiki</a>'
                        b'<a class="result__snippet">How to</a></div>'
                        b'<div class="result"><a class="result__a" href="https://realblog.example/post">Real Post</a>'
                        b'<a class="result__snippet">By nonfake researcher</a></div>'
                        b'</body></html>',
                        200,
                        {},
                    )
                if "consent.youtube.com" in url:
                    return (
                        b'<html><title>Before you continue to YouTube</title>'
                        b'<body>Before you continue to YouTube <a href="https://policies.google.com/privacy">Privacy</a></body></html>',
                        200,
                        {},
                    )
                if "unrelated-news.example" in url:
                    return (
                        b'<html><title>Daily News</title>'
                        b'<body>Cookie banner <a href="https://random-ad.example/track">Ad</a></body></html>',
                        200,
                        {},
                    )
                return b"", 404, {}

            ws15 = asyncio.run(collect("web_search", "nonfake", g15, None, opsec="passive", root=root15, case="nonfake", fetch_fn=fetch15))
            assert ws15["ok"] and "realblog.example/post" in ws15["detail"], ws15
            assert "namegeneratorcentral.com" not in ws15["detail"] and "wikihow.com" not in ws15["detail"], ws15
            assert g15.get_entity("domain", "realblog.example") is None
            assert g15.get_entity("domain", "namegeneratorcentral.com") is None
            assert g15.get_entity("query", "nonfake") is None
            assert g15.search_evidence("researcher"), "web_search raw page must be FTS5 indexed"

            cw15 = asyncio.run(
                collect("fetch_page", "https://consent.youtube.com/m?continue=x", g15, None, opsec="passive", root=root15, case="nonfake", fetch_fn=fetch15)
            )
            assert not cw15["ok"] and cw15.get("status") == "blocked_consent", cw15
            assert g15.get_entity("domain", "policies.google.com") is None

            ag15 = asyncio.run(
                collect("fetch_page", "https://unrelated-news.example/article", g15, None, opsec="passive", root=root15, case="nonfake", fetch_fn=fetch15)
            )
            assert ag15["ok"], ag15
            assert g15.get_entity("domain", "random-ad.example") is None

        # Barrier clustering: bare username never transitively merges unrelated profiles
        with OsintGraph(root=root15, case="barriers") as gb15:
            u_sh, _ = gb15.add_entity("username", "sharednick", hop=0)
            p_gh15, _ = gb15.add_entity("profile", "github:sharednick", hop=1, attrs={"display_name": "Alice Dev"})
            p_tg15, _ = gb15.add_entity("profile", "telegram:sharednick", hop=1, attrs={"display_name": "Bob Broker"})
            p_gl15, _ = gb15.add_entity("profile", "gitlab:sharednick", hop=1, attrs={"display_name": "Alice Dev"})
            ev_b1 = save_evidence(b"e1", source_family="src1", tier="primary", url="https://github.com/sharednick", root=root15, case="barriers")
            ev_b2 = save_evidence(b"e2", source_family="src2", tier="primary", url="https://gitlab.com/sharednick", root=root15, case="barriers")

            gb15.add_relation(u_sh, p_gh15, "has_profile", evidence_meta=ev_b1, summary="gh")
            gb15.add_relation(u_sh, p_tg15, "has_profile", evidence_meta=ev_b1, summary="tg")
            cl_sep = build_actor_clusters(gb15)
            assert cl_sep == [], cl_sep

            r_sa = gb15.add_relation(p_gh15, p_gl15, "same_actor", evidence_meta=ev_b1, summary="same dev")
            gb15.add_evidence(ev_b2, relation_id=r_sa, summary="gitlab match")
            assert gb15.recompute_status(r_sa) == "HYPOTHESIS"
            cl_mrg = build_actor_clusters(gb15)
            merged_c = [c for c in cl_mrg if "github:sharednick" in c["profiles"]]
            assert len(merged_c) == 1 and "gitlab:sharednick" in merged_c[0]["profiles"], cl_mrg
            assert "telegram:sharednick" not in merged_c[0]["profiles"], merged_c

        # 16. Person target_mode guard, translit variants, 30+ enum platforms, multi-engine social_dork, clean clusters & 9-section dossier
        slug16 = _init_osint_case("@NoNFake", root=root15)
        with OsintGraph(root=root15, case=slug16) as gp16:
            assert gp16.get_meta("target_mode") == "person"
            assert gp16.get_meta("target_kind") == "username"
            edu_blk = asyncio.run(collect("crtsh", "duikt.edu.ua", gp16, None, opsec="passive", root=root15, case=slug16))
            unpkg_blk = asyncio.run(collect("dns", "unpkg.com", gp16, None, opsec="semi-passive", root=root15, case=slug16))
            assert not edu_blk["ok"] and edu_blk["blocked"] == "person_mode_infra_guard", edu_blk
            assert not unpkg_blk["ok"] and unpkg_blk["blocked"] == "person_mode_infra_guard", unpkg_blk

        # EN/RU/UA transliteration & name equivalence handle permutations
        vars_ua = generate_handle_variants("Диана Иванова", max_variants=16, deep=True)
        assert any("diana" in v for v in vars_ua) and any("diyana" in v for v in vars_ua), vars_ua
        vars_y = generate_handle_variants("@NoNFake", max_variants=12, deep=True)
        assert any(v.startswith(("its_", "the_", "real_")) or v.endswith(("_official", "dev")) for v in vars_y), vars_y

        # Multi-engine Bing fallback + social_dork clue extraction (phones, emails, bio_links, geo_clues, associates)
        with OsintGraph(root=root15, case="dork_case") as gd16:
            gd16.set_meta("target", "@diana_k")
            gd16.set_meta("target_mode", "person")
            gd16.set_meta("operator_brief", "Kyiv Warsaw")

            async def dork_fetch(url: str, _headers=None):
                if "lite.duckduckgo.com" in url:
                    return b"<html><script src='/anomaly.js'></script>bots use DuckDuckGo</html>", 202, {}
                if "www.bing.com/search?" in url:
                    import base64
                    u1 = "a1" + base64.urlsafe_b64encode(b"https://www.instagram.com/diana_k/").decode().rstrip("=")
                    u2 = "a1" + base64.urlsafe_b64encode(b"https://linktr.ee/diana_k").decode().rstrip("=")
                    html_b = (
                        '<html><body><ol id="b_results">'
                        f'<li class="b_algo"><h2><a href="https://www.bing.com/ck/a?!&&u={u1}">Diana (@diana_k) Instagram</a></h2>'
                        '<div class="b_caption"><p>Originally from Kyiv, currently lives in Warsaw. Student at KPI. Friends with @kate_w and @max_dev.</p></div></li>'
                        f'<li class="b_algo"><h2><a href="https://www.bing.com/ck/a?!&&u={u2}">diana_k | Linktree</a></h2>'
                        '<div class="b_caption"><p>Contact +380 67-123-4567 or diana.real@gmail.com and https://wa.me/48500111222</p></div></li>'
                        '</ol></body></html>'
                    ).encode("utf-8")
                    return html_b, 200, {}
                return b"", 404, {}

            sd_res = asyncio.run(
                run_osint_tool(
                    "osint_collect",
                    {"collector": "social_dork", "target": "@diana_k", "variants": ["diana.k", "di_k"]},
                    root=root15,
                    case="dork_case",
                    fetch_fn=dork_fetch,
                )
            )
            assert "hits across" in sd_res and "bing" in sd_res, sd_res
            assert "+380671234567" in sd_res and "+48500111222" in sd_res, sd_res
            assert "diana.real@gmail.com" in sd_res and "https://linktr.ee/diana_k" in sd_res, sd_res
            assert "Kyiv" in sd_res and "Warsaw" in sd_res, sd_res
            assert "kate_w" in sd_res and "max_dev" in sd_res, sd_res
            assert gd16.get_entity("domain", "www.instagram.com") is None
            assert gd16.search_evidence("Warsaw"), "social_dork must index results in FTS5"

            # Refuted homonym & bare username isolation + clean 9-section dossier + Unverified Leads spam filter
            u_main, _ = gd16.add_entity("username", "diana_k", hop=0)
            p_ig, _ = gd16.add_entity(
                "profile", "instagram:diana_k", hop=1,
                attrs={
                    "url": "https://www.instagram.com/diana_k/",
                    "display_name": "Diana K",
                    "bio": "Originally from Kyiv, lives in Warsaw",
                    "location": "Warsaw, Poland",
                    "past_location": "Kyiv, Ukraine",
                    "education": "KPI",
                    "phones": ["+380671234567"],
                    "bio_links": ["https://linktr.ee/diana_k"],
                    "tz_histogram": {"+02:00": 5},
                    "hour_histogram": {"18": 4},
                },
            )
            p_fake, _ = gd16.add_entity(
                "profile", "gitlab:diana_k", hop=1,
                attrs={"url": "https://gitlab.com/diana_k", "display_name": "Restored [.-.]"},
            )
            d_arch, _ = gd16.add_entity("domain", "archive.org", hop=1)
            d_unpkg, _ = gd16.add_entity("domain", "unpkg.com", hop=1)
            d_ddg_l, _ = gd16.add_entity("domain", "lite.duckduckgo.com", hop=1)
            u_friend, _ = gd16.add_entity("username", "kate_w", hop=1)
            e_em, _ = gd16.add_entity("email", "diana.real@gmail.com", hop=1)
            r_repo_ent, _ = gd16.add_entity("repo", "diana_k/dotfiles", hop=1)
            ev_s = save_evidence(b"ig-src", source_family="profile_enum", tier="primary", url="https://www.instagram.com/diana_k/", root=root15, case="dork_case")
            ev_s2 = save_evidence(b"lt-src", source_family="social_dork", tier="secondary", url="https://linktr.ee/diana_k", root=root15, case="dork_case")

            r_hp_ig = gd16.add_relation(u_main, p_ig, "has_profile", evidence_meta=ev_s, summary="ig profile")
            gd16.add_evidence(ev_s2, relation_id=r_hp_ig, summary="dork link")
            gd16.record_critic(r_hp_ig, "PROMOTE", "corroborated")
            gd16.add_relation(p_ig, e_em, "uses_email", evidence_meta=ev_s2, summary="linktree email")
            gd16.add_relation(p_ig, u_friend, "friend_of", evidence_meta=ev_s, summary="tagged friend")
            gd16.add_relation(u_main, p_fake, "has_profile", evidence_meta=ev_s, summary="handle collision")
            r_ref_f = gd16.add_relation(p_ig, p_fake, "same_actor", evidence_meta=ev_s, summary="homonym check")
            gd16.record_critic(r_ref_f, "REFUTE", "unrelated restored gitlab account")
            gd16.add_relation(u_main, r_repo_ent, "owns_repo", evidence_meta=ev_s, summary="repo")
            gd16.add_relation(d_unpkg, u_friend, "mentions_handle", evidence_meta=ev_s, summary="cdn mention")

            doss16 = export_all(
                gd16, root15 / "reports16", root=root15, slug="dork_case",
                assessment="Diana K moved from Kyiv to Warsaw; gitlab:diana_k is an unrelated homonym.",
                next_pivots=["Probe linktr.ee/diana_k outbound links"],
            )
            md16 = Path(doss16["md"]).read_text(encoding="utf-8")
            js16 = json.loads(Path(doss16["json"]).read_text(encoding="utf-8"))

            for dom_bad in ("archive.org", "unpkg.com", "lite.duckduckgo.com"):
                assert all(dom_bad not in cl["domains"] and dom_bad not in cl["label"] for cl in js16["actor_clusters"]), js16["actor_clusters"]
            fake_cl = [cl for cl in js16["actor_clusters"] if "gitlab:diana_k" in cl["profiles"]]
            assert not fake_cl, fake_cl

            expected_headers = [
                "## Subject Summary & Assessment",
                "## Identity & Aliases",
                "## Contacts & Identifiers",
                "## Social Media & Platform Accounts",
                "## Geography, Timeline & Activity",
                "## Social Circle, Associates & Friends",
                "## Disambiguated Homonyms & Ruled-Out Noise",
                "## Recommended Next Pivots",
                "## Chain of Custody",
            ]
            pos16 = [md16.index(h) for h in expected_headers]
            assert pos16 == sorted(pos16), pos16
            assert "| instagram | `diana_k` | `https://www.instagram.com/diana_k/` |" in md16, md16
            assert "Restored [.-.]" not in md16.split("## Social Media & Platform Accounts", 1)[1].split("## Geography", 1)[0], md16
            assert "+380671234567" in md16 and "diana.real@gmail.com" in md16 and "https://linktr.ee/diana_k" in md16, md16
            assert "Kyiv, Ukraine" in md16 and "Warsaw, Poland" in md16 and "+02:00" in md16, md16
            assert "kate_w" in md16 and "unrelated restored gitlab account" in md16, md16
            leads16 = md16.split("### Unverified Leads", 1)[1].split("## Disambiguated Homonyms & Ruled-Out Noise", 1)[0]
            assert "owns_repo" not in leads16 and "unpkg.com" not in leads16, leads16

            from ..chat import _EMOJI_RE
            assert _EMOJI_RE.search(md16) is None

        # 17. email_intel (+holehe), shodan InternetDB (+key redaction), archive.ph timemap, breach_check, EXIF GEOINT & reverse-image links
        assert parse_holehe_output(
            "Twitter : [-]\n[+] instagram\n[+] spotify.com\n[x] tiktok\n[+] instagram\n"
        ) == ["instagram", "spotify.com"]
        snaps17 = parse_archive_timemap(
            '<https://x.com/alice>; rel="original",\n'
            '<https://archive.ph/20250501120000/https://x.com/alice>; rel="memento"; datetime="Thu, 01 May 2025 12:00:00 GMT",\n'
        )
        assert len(snaps17) == 1 and "archive.ph/20250501120000" in snaps17[0]["url"], snaps17
        parsed_ex17 = parse_exif_metadata(
            {"GPSLatitude": "55 deg 40' 34.00\" N", "GPSLongitude": 12.5683, "Make": "Apple", "Model": "iPhone 15 Pro", "CreateDate": "2025:06:01 14:00:00"}
        )
        assert parsed_ex17["geo"]["lat"] > 55.6 and parsed_ex17["device"]["label"] == "Apple iPhone 15 Pro", parsed_ex17

        png17 = (
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x02\x00\x00\x00\x02\x08\x02"
            b"\x00\x00\x00\xfd\xd4\x9as\x00\x00\x00\x12IDATx\x9cc`\xa0\x06\x00\x00\x00"
            b"\x1e\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
        )

        async def fetch17(url: str, headers: dict | None = None):
            hdrs = {k.lower(): v for k, v in (headers or {}).items()}
            if url == "https://internetdb.shodan.io/93.184.215.77":
                return json.dumps({
                    "ip": "93.184.215.77",
                    "ports": [22, 443],
                    "hostnames": ["edge.target.example"],
                    "cpes": ["cpe:/a:nginx:nginx:1.24.0"],
                    "tags": ["cloud"],
                    "vulns": ["CVE-2024-9999"],
                }).encode(), 200, {}
            if url.startswith("https://api.shodan.io/shodan/host/93.184.215.77?key=SECRET_SHODAN_123"):
                return json.dumps({"org": "Acme Hosting", "asn": "AS64500", "ports": [8443]}).encode(), 200, {}
            if url.startswith("https://en.gravatar.com/") and url.endswith(".json"):
                return json.dumps({
                    "entry": [{
                        "displayName": "Alice Example",
                        "preferredUsername": "alice_ex",
                        "currentLocation": "Copenhagen, DK",
                        "accounts": [{"shortname": "twitter", "username": "alice_tw", "url": "https://x.com/alice_tw"}],
                    }]
                }).encode(), 200, {}
            if url.startswith("https://keybase.io/_/api/1.0/user/autocomplete.json"):
                return json.dumps({"completions": [{"components": {"username": {"val": "alice_kb"}, "full_name": {"val": "Alice Keybase"}}}]}).encode(), 200, {}
            if url.startswith("https://api.github.com/search/commits"):
                return json.dumps({"items": [{"author": {"login": "alice-gh"}, "commit": {"author": {"name": "Alice GH"}}, "repository": {"full_name": "alice-gh/app"}}]}).encode(), 200, {}
            if url.startswith("https://keys.openpgp.org/pks/lookup"):
                return b"info:1:1\npub:CAFEBABE12345678CAFEBABE12345678CAFEBABE:1:4096:1700000000::\n", 200, {}
            if "web.archive.org/cdx/search/cdx?url=https%3A//x.com/alice_ex" in url:
                return json.dumps([["original", "timestamp", "statuscode"], ["https://x.com/alice_ex", "20240101010101", "200"]]).encode(), 200, {}
            if url == "https://archive.ph/timemap/https://x.com/alice_ex":
                return (
                    b'<https://archive.ph/20250501120000/https://x.com/alice_ex>; rel="memento"; datetime="Thu, 01 May 2025 12:00:00 GMT"\n',
                    200,
                    {},
                )
            if url.startswith("https://haveibeenpwned.com/api/v3/breachedaccount/") and hdrs.get("hibp-api-key") == "SECRET_HIBP_999":
                return json.dumps([{"Name": "ExampleBreach", "Domain": "examplebreach.test", "BreachDate": "2022-03-10", "DataClasses": ["Emails"]}]).encode(), 200, {}
            if url.startswith("https://cavalier.hudsonrock.com/api/json/v2/osint-tools/"):
                return json.dumps({"stealers": [{"date_compromised": "2023-01-02", "operating_system": "Windows 11", "computer_name": "ALICE-PC"}]}).encode(), 200, {}
            if "lite.duckduckgo.com/lite/" in url:
                return (
                    b'<html><body><div class="result"><a class="result__a" href="https://pastebin.com/raw/abc123">Paste alice</a>'
                    b'<a class="result__snippet">alice@acme.example leaked list</a></div></body></html>',
                    200,
                    {},
                )
            if url == "https://cdn.example/avatar17.png":
                return png17, 200, {}
            return b"{}", 404, {}

        async def mock_holehe(_em: str) -> str:
            return "[+] instagram\n[-] twitter\n[+] spotify\n"

        async def mock_exif(_p: Path) -> dict:
            return {
                "GPSLatitude": "55 deg 40' 34.00\" N",
                "GPSLongitude": "12 deg 34' 6.00\" E",
                "Make": "Apple",
                "Model": "iPhone 15",
                "Software": "iOS 18.1",
                "CreateDate": "2025:06:01 14:22:00",
                "OffsetTimeOriginal": "+02:00",
            }

        with OsintGraph(root=root15, case="case17") as g17:
            g17.set_meta("target", "alice@acme.example")
            g17.set_meta("target_mode", "person")
            keep_sh = os.environ.get("SHODAN_API_KEY")
            keep_hb = os.environ.get("HIBP_API_KEY")
            os.environ["SHODAN_API_KEY"] = "SECRET_SHODAN_123"
            os.environ["HIBP_API_KEY"] = "SECRET_HIBP_999"
            try:
                async def _run17():
                    sh_cdn = await collect("shodan", "104.16.1.1", g17, None, opsec="passive", root=root15, case="case17", fetch_fn=fetch17)
                    sh_ok = await collect("shodan", "93.184.215.77", g17, None, opsec="passive", root=root15, case="case17", fetch_fn=fetch17)
                    em_ok = await collect("email_intel", "alice@acme.example", g17, None, opsec="passive", root=root15, case="case17", fetch_fn=fetch17, holehe_fn=mock_holehe)
                    wb_url = await collect("wayback", "https://x.com/alice_ex", g17, None, opsec="passive", root=root15, case="case17", fetch_fn=fetch17)
                    br_ok = await collect("breach_check", "alice@acme.example", g17, None, opsec="passive", root=root15, case="case17", fetch_fn=fetch17)
                    mp_ok = await collect("media_probe", "https://cdn.example/avatar17.png", g17, None, opsec="passive", root=root15, case="case17", fetch_fn=fetch17, exif_fn=mock_exif)
                    return sh_cdn, sh_ok, em_ok, wb_url, br_ok, mp_ok

                sh_cdn, sh_ok, em_ok, wb_url, br_ok, mp_ok = asyncio.run(_run17())
            finally:
                os.environ.pop("SHODAN_API_KEY", None) if keep_sh is None else os.environ.__setitem__("SHODAN_API_KEY", keep_sh)
                os.environ.pop("HIBP_API_KEY", None) if keep_hb is None else os.environ.__setitem__("HIBP_API_KEY", keep_hb)

            assert sh_cdn["ok"] and "skipped noisy/CDN" in sh_cdn["summary"], sh_cdn
            assert sh_ok["ok"] and "CVE-2024-9999" in sh_ok["detail"] and "8443" in sh_ok["detail"], sh_ok
            assert g17.get_entity("service", "port:443") is not None
            assert g17.get_entity("domain", "edge.target.example") is not None

            assert em_ok["ok"] and "alice_kb" in em_ok["detail"] and "alice-gh" in em_ok["detail"], em_ok
            assert g17.get_entity("service", "holehe:instagram") is not None
            assert g17.get_entity("service", "holehe:spotify") is not None
            assert g17.get_entity("pgp_key", "CAFEBABE12345678CAFEBABE12345678CAFEBABE") is not None

            assert wb_url["ok"] and "1 Wayback, 1 archive.ph snapshots" in wb_url["summary"], wb_url
            assert "archive.ph/20250501120000" in wb_url["detail"], wb_url

            assert br_ok["ok"] and "ExampleBreach" in br_ok["detail"] and "pastebin.com/raw/abc123" in br_ok["detail"], br_ok
            assert g17.get_entity("service", "breach:examplebreach") is not None
            assert g17.get_entity("service", "hudsonrock:alice@acme.example") is not None

            assert mp_ok["ok"] and "gps=55.676111" in mp_ok["summary"] and "Apple iPhone 15" in mp_ok["summary"], mp_ok
            assert g17.get_entity("geo", "55.676111,12.568333") is not None
            assert g17.get_entity("device", "Apple iPhone 15") is not None

            doss17 = export_all(g17, root15 / "reports17", root=root15, slug="case17")
            md17 = Path(doss17["md"]).read_text(encoding="utf-8")
            assert "SECRET_SHODAN_123" not in md17 and "SECRET_HIBP_999" not in md17, md17
            assert "### Media EXIF & GEOINT" in md17 and "55.676111, 12.568333" in md17 and "Apple iPhone 15" in md17, md17
            assert "### Visual / Avatar Reverse-Image Pivots" in md17, md17
            assert "https://yandex.com/images/search?rpt=imageview&url=https%3A%2F%2Fcdn.example%2Favatar17.png" in md17, md17
            assert "https://lens.google.com/uploadbyurl?url=https%3A%2F%2Fcdn.example%2Favatar17.png" in md17, md17
            assert "https://tineye.com/search?url=https%3A%2F%2Fcdn.example%2Favatar17.png" in md17, md17
            assert _EMOJI_RE.search(md17) is None

            schemas17 = {t["function"]["name"]: t["function"] for t in osint_tool_schemas("passive")}
            col_enum = schemas17["osint_collect"]["parameters"]["properties"]["collector"]["enum"]
            for needed in ("email_intel", "phone_intel", "shodan", "breach_check", "social_dork"):
                assert needed in col_enum, col_enum
            assert _EMOJI_RE.search(format_osint_guide()) is None

        # 18. osint-recon integration: phone_intel (+pivot_urls + dork noise filtering), enhanced variants, email_intel services
        vars18 = generate_handle_variants("Demo_User", max_variants=20, deep=True)
        for exp_v in ("user_demo", "userdemo", "user.demo", "demo", "_demo_user_", "_user_demo_"):
            assert exp_v in vars18, (exp_v, vars18)

        with OsintGraph(root=root15, case="case18") as g18:
            g18.set_meta("target", "+12025550147")
            g18.set_meta("target_mode", "person")

            async def fetch18(url: str, _headers=None):
                import base64
                if "www.bing.com/search" in url:
                    u_good = "a1" + base64.urlsafe_b64encode(b"https://t.me/alice_ua").decode().rstrip("=")
                    u_noise = "a1" + base64.urlsafe_b64encode(b"https://chatgpt.com/").decode().rstrip("=")
                    html_b = (
                        '<ol id="b_results">'
                        f'<li class="b_algo"><h2><a href="https://www.bing.com/ck/a?!&&u={u_good}">Alice TG</a></h2>'
                        '<div class="b_caption"><p>Ping +12025550147 on Telegram</p></div></li>'
                        f'<li class="b_algo"><h2><a href="https://www.bing.com/ck/a?!&&u={u_noise}">ChatGPT</a></h2>'
                        '<div class="b_caption"><p>AI chat unrelated</p></div></li>'
                        "</ol>"
                    ).encode("utf-8")
                    return html_b, 200, {}
                if url == "https://spclient.wg.spotify.com/signup/public/v1/account?validate=1&email=bob%40acme.example":
                    return json.dumps({"status": 20}).encode(), 200, {"content-type": "application/json"}
                return b"{}", 404, {}

            ph_out = asyncio.run(
                run_osint_tool(
                    "osint_collect",
                    {"collector": "phone_intel", "target": "+12025550147"},
                    root=root15,
                    case="case18",
                    fetch_fn=fetch18,
                )
            )
            assert "region=US" in ph_out and "https://t.me/+12025550147" in ph_out and "https://wa.me/12025550147" in ph_out, ph_out
            assert "https://t.me/alice_ua" in ph_out and "chatgpt.com" not in ph_out, ph_out
            ph_ent = g18.get_entity("phone", "+12025550147")
            assert ph_ent and ph_ent["attrs"]["pivot_urls"]["whatsapp"] == "https://wa.me/12025550147", ph_ent
            assert g18.get_entity("service", "phone_service:telegram_phone") is None

            em18 = asyncio.run(
                collect("email_intel", "bob@acme.example", g18, None, opsec="passive", root=root15, case="case18", fetch_fn=fetch18, holehe_fn=mock_holehe)
            )
            assert em18["ok"] and g18.get_entity("service", "email_service:spotify_signup") is not None, em18

            doss18 = export_all(g18, root15 / "reports18", root=root15, slug="case18")
            md18 = Path(doss18["md"]).read_text(encoding="utf-8")
            assert "https://t.me/+12025550147" in md18 and "https://wa.me/12025550147" in md18, md18
            _p_bundled = Path(__file__).resolve().parents[1] / "prompt" / "modes" / "osint"
            _p_repo = Path(__file__).resolve().parents[3] / "prompt" / "modes" / "osint"
            prompt_osint = (_p_bundled if _p_bundled.is_file() else _p_repo).read_text(encoding="utf-8")
            assert _EMOJI_RE.search(prompt_osint) is None and _EMOJI_RE.search(md18) is None

            # username_enum status breakdown (not_found/waf_blocked) + social_dork target operator sanitization
            from .collect import _sanitize_social_dork_target
            assert _sanitize_social_dork_target('site:x.com "demo_user" OR site:twitter.com "demo_user"') == "demo_user"
            assert _sanitize_social_dork_target('site:instagram.com "demo_user"') == "demo_user"
            assert _sanitize_social_dork_target("@Demo_User") == "@Demo_User"

            async def enum_status_fetch(url: str, _headers=None):
                if url == "https://api.github.com/users/stat_user":
                    return json.dumps({"login": "stat_user", "name": "Stat User"}).encode(), 200, {}
                if url == "https://x.com/stat_user":
                    return b"<html><title>Just a moment...</title><body>cf-browser-verification</body></html>", 403, {"cf-mitigated": "challenge"}
                return b"Not Found", 404, {}

            stat_out = asyncio.run(
                run_osint_tool(
                    "osint_collect",
                    {"collector": "username_enum", "target": "stat_user", "platforms": ["github", "gitlab", "x"]},
                    root=root15,
                    case="case18",
                    fetch_fn=enum_status_fetch,
                )
            )
            assert "1/3 hits" in stat_out and "waf_blocked=1" in stat_out, stat_out
            assert "not_found (1): gitlab" in stat_out and "waf_blocked (1): x" in stat_out, stat_out

        # 19. Dossier quality: Bluesky stub rejection, reserved handle noise, dummy phones, isolated geo, image-only reverse pivots
        from osint_recon import is_dummy_phone as _is_dummy_phone

        from .collect import _extract_rich_clues
        clues19 = _extract_rich_clues(
            "Footer @tos @workshop @market @discussions @habr_eng friend @real_friend +12000000000 +12000000001 +12025550147 support@instagram.com press@reddit.com abuse@telegram.org support@duckduckgo.com info@startpage.com help@google.com real@example.org",
            [
                "https://linktr.ee/blog/post?utm_source=footer",
                "https://account.beacons.ai/signup",
                "https://linktr.ee/target_u",
            ],
        )
        assert clues19["emails"] == ["real@example.org"], clues19["emails"]
        for bad_h in ("tos", "workshop", "market", "discussions", "habr_eng"):
            assert bad_h not in clues19["handles"], clues19["handles"]
        assert "real_friend" in clues19["handles"], clues19["handles"]
        assert _is_dummy_phone("+12000000000") and _is_dummy_phone("+12000000001")
        assert clues19["phones"] == ["+12025550147"], clues19["phones"]
        assert clues19["bio_links"] == ["https://linktr.ee/target_u"], clues19["bio_links"]

        with OsintGraph(root=root15, case="case19") as g19:
            g19.set_meta("target", "demo_user")
            g19.set_meta("target_mode", "person")
            u_t19, _ = g19.add_entity("username", "demo_user", hop=0)
            p_real19, _ = g19.add_entity(
                "profile", "instagram:demo_alt", hop=1,
                attrs={"url": "https://www.instagram.com/demo_alt/", "display_name": "Demo Alt"},
            )
            p_bsky_stub, _ = g19.add_entity(
                "profile", "bluesky:demo_user", hop=1,
                attrs={"url": "https://bsky.app/profile/demo_user.bsky.social", "display_name": "Bluesky", "bio": "Bluesky"},
            )
            p_hom19, _ = g19.add_entity(
                "profile", "threads:other_alt", hop=1,
                attrs={"url": "https://www.threads.net/@other_alt", "display_name": "OTHERNAME", "location": "Tokyo", "past_location": "OTHERNAME"},
            )
            p_tg_probe, _ = g19.add_entity(
                "profile", "telegram:userdemo", hop=1,
                attrs={"url": "https://t.me/s/userdemo", "display_name": ""},
            )
            g19.add_entity("phone", "+12000000000", hop=1)
            g19.add_entity("phone", "+12025550147", hop=1)
            g19.add_entity("media", "media:html_bad", hop=1, attrs={"url": "https://t.me/s/demo_user"})
            g19.add_entity("media", "media:logo_bad", hop=1, attrs={"url": "https://telegram.org/img/t_logo_2x.png"})
            g19.add_entity("media", "media:real_img", hop=1, attrs={"url": "https://cdn4.telesco.pe/file/avatar19.jpg"})

            ev19a = save_evidence(b"ig", source_family="profile_enum", tier="primary", url="https://www.instagram.com/demo_alt/", root=root15, case="case19")
            ev19b = save_evidence(b"th", source_family="social_dork", tier="secondary", url="https://www.threads.net/@demo_alt", root=root15, case="case19")
            r19 = g19.add_relation(u_t19, p_real19, "same_actor", evidence_meta=ev19a, summary="verified target ig")
            g19.add_evidence(ev19b, relation_id=r19, summary="threads link")
            g19.record_critic(r19, "PROMOTE", "verified target profile")
            g19.add_relation(u_t19, p_bsky_stub, "has_profile", evidence_meta=ev19a, summary="stub")
            g19.add_relation(u_t19, p_tg_probe, "has_profile", evidence_meta=ev19a, summary="probe")

            async def html_media_fetch(url: str, _headers=None):
                return b"<!doctype html><html><title>Login</title></html>", 200, {"content-type": "text/html"}

            mp_html_res = asyncio.run(
                collect("media_probe", "https://t.me/s/demo_user", g19, None, opsec="passive", root=root15, case="case19", fetch_fn=html_media_fetch)
            )
            assert not mp_html_res["ok"] and "HTML page" in mp_html_res["summary"], mp_html_res

            doss19 = export_all(g19, root15 / "reports19", root=root15, slug="case19")
            md19 = Path(doss19["md"]).read_text(encoding="utf-8")
            assert "Primary Subject Cluster:** `demo_user / Demo Alt`" in md19, md19
            assert "Demo_User / Bluesky" not in md19 and "threads:other_alt" not in md19.split("## Identity & Aliases", 1)[1].split("## Contacts", 1)[0], md19
            assert "+12000000000" not in md19 and "+12025550147" in md19, md19
            assert "https://t.me/s/userdemo" not in md19.split("## Contacts & Identifiers", 1)[1].split("## Social Media", 1)[0], md19
            geo19 = md19.split("## Geography, Timeline & Activity", 1)[1].split("## Social Circle", 1)[0]
            assert "Tokyo" not in geo19 and "OTHERNAME" not in geo19, geo19
            vis19 = md19.split("### Visual / Avatar Reverse-Image Pivots", 1)[1].split("## Chain of Custody", 1)[0]
            assert "avatar19.jpg" in vis19 and "t.me/s/demo_user" not in vis19 and "t_logo_2x.png" not in vis19, vis19

            # 20. osint_graph(action="read_evidence") HTML extraction & pagination
            ev20 = save_evidence(
                b"<html><head><script>bad()</script></head><body><h1>Profile Bio</h1><p>Alice lives in Kyiv and works at Acme.</p></body></html>",
                source_family="web_fetch", tier="primary", url="https://example.org/alice", ext="html", root=root15, case="case19",
            )
            g19.add_evidence(ev20, summary="alice html")
            read_p1 = asyncio.run(
                run_osint_tool("osint_graph", {"action": "read_evidence", "sha256": ev20["sha256"][:12], "offset": 0, "limit": 12}, root=root15, case="case19")
            )
            read_p2 = asyncio.run(
                run_osint_tool("osint_graph", {"action": "read_evidence", "sha256": ev20["sha256"][:12], "offset": 12, "limit": 200}, root=root15, case="case19")
            )
            assert f"sha256={ev20['sha256'][:12]}" in read_p1 and "Profile Bio" in read_p1 and "bad()" not in read_p1, read_p1
            assert "Alice lives in Kyiv" in read_p2, read_p2
            read_miss = asyncio.run(
                run_osint_tool("osint_graph", {"action": "read_evidence", "sha256": "deadbeef0000"}, root=root15, case="case19")
            )
            assert "error: evidence not found" in read_miss, read_miss

            # 21. fetch_page summary includes title + og:description
            async def og_fetch(url: str, _headers=None):
                return (
                    b'<html><head><title>Alice (@alice_sec)</title>'
                    b'<meta property="og:description" content="Security researcher in Kyiv."></head>'
                    b"<body><p>alice_sec profile</p></body></html>"
                ), 200, {"content-type": "text/html"}

            fp21 = asyncio.run(
                collect("fetch_page", "https://example.org/alice_sec", g19, None, opsec="passive", root=root15, case="case19", fetch_fn=og_fetch)
            )
            assert fp21["ok"] and "Alice (@alice_sec)" in fp21["summary"] and "Security researcher in Kyiv." in fp21["summary"], fp21

            # 22. Extended-tier person sweep & batched multi-variant social_dorks
            from .collect import _build_social_dorks
            d22 = dict(_build_social_dorks("demo_user", [f"var_{i}" for i in range(12)], "Dana Kharkiv Copenhagen"))
            assert "site:carrd.co" in d22["bio_aggregators"] and '"var_8"' in d22["bio_aggregators"], d22
            assert '"var_9"' not in d22["bio_aggregators"] and "site:last.fm" in d22["lifestyle_gaming"], d22
            assert "inurl:forum" in d22["forums_communities"] and '"Kharkiv"' in d22["hint_context"], d22

            async def ext_enum_fetch(url: str, _headers=None):
                if "api.github.com/users/ext_u" in url:
                    return json.dumps({"login": "ext_u", "name": "Ext User"}).encode(), 200, {}
                return b"Not Found", 404, {}

            ext_out = asyncio.run(
                run_osint_tool("osint_collect", {"collector": "username_enum", "target": "ext_u"}, root=root15, case="case19", fetch_fn=ext_enum_fetch)
            )
            assert "1/" in ext_out and "(+6" in ext_out or "more)" in ext_out, ext_out

            # 23. correlate_anchors (dHash, self-link, homonym quarantine) & Steam/Bluesky/TG associate extraction
            from .correlate import correlate_anchors
            clues23 = _extract_rich_clues(
                "Forwarded from @tg_pal\n"
                "https://steamcommunity.com/id/u/friends/?xml=1 <friendsList><friend><steamID64>76561198000000099</steamID64></friend></friendsList>\n"
                '{"did":"did:plc:1","follows":[{"handle":"bsky_pal.bsky.social"}]}',
                [],
            )
            assert "tg_pal" in clues23["handles"] and "76561198000000099" in clues23["handles"] and "bsky_pal.bsky.social" in clues23["handles"], clues23

            with OsintGraph(root=root15, case="case23") as g23:
                g23.set_meta("target", "demo_user")
                g23.set_meta("target_mode", "person")
                g23.add_entity("profile", "instagram:demo_user", hop=1, attrs={"url": "https://www.instagram.com/demo_user", "avatar_dhash": "dhash:00000000000000ff", "avatar_url": "https://cdn.example/a.jpg", "bio_links": ["https://www.threads.net/@demo_user"]})
                g23.add_entity("profile", "threads:demo_user", hop=1, attrs={"url": "https://www.threads.net/@demo_user", "avatar_dhash": "dhash:00000000000000fe", "avatar_url": "https://cdn.example/b.jpg"})
                g23.add_entity("profile", "twitter:homonym_jp", hop=1, attrs={"url": "https://x.com/homonym_jp", "display_name": "田中", "location": "Tokyo"})
                c23 = correlate_anchors(g23, "Dana from Kharkiv, Ukraine")
                assert c23["avatar_matches"] >= 1 and c23["linked_promotions"] >= 1 and c23["quarantined"] == 1, c23
                hom_ent = g23.get_entity("profile", "twitter:homonym_jp")
                assert hom_ent is not None and hom_ent["noise_reason"] == "homonym", hom_ent

                from .dossier import build_llm_digest
                dig = build_llm_digest(g23, case_data={"search_backend_status": "html_fallback_rate_limited"}, max_chars=5000)
                assert len(dig) <= 5000 and "SEARCH_BACKEND_WARNING" in dig and "QUARANTINED HOMONYMS" in dig, dig

            # 24. sweep dispatches domain targets to infra collectors instead of username probes
            from .collect import collect_sweep

            async def infra_fetch(url: str, _headers=None):
                if "crt.sh" in url:
                    return json.dumps([{"name_value": "www.example.com", "issuer_name": "Test CA"}]).encode(), 200, {}
                if "web.archive.org" in url:
                    return b'[["original","timestamp","statuscode"],["https://www.example.com/x","20200102000000","200"]]', 200, {}
                return b"", 404, {}

            with OsintGraph(root=root15, case="case24") as g24:
                g24.set_meta("target", "example.com")
                g24.set_meta("target_kind", "domain")
                g24.set_meta("target_mode", "infra")
                sw24 = asyncio.run(collect_sweep("example.com", g24, None, opsec="passive", root=root15, case="case24", fetch_fn=infra_fetch))
                assert sw24["ok"] and "crtsh" in sw24["summary"] and "wayback" in sw24["summary"], sw24
                assert sw24["case_data"]["search_backend_status"] == "infra:domain"
                assert g24.get_entity("username", "example.com") is None
                assert g24.get_entity("domain", "www.example.com") is not None

            # 25. Snapshot diff / monitoring surface
            with OsintGraph(root=root15, case="case25") as g25:
                g25.add_entity("username", "alice", hop=0)
                d25a = g25.record_snapshot()
                assert d25a["initial"] and not d25a["added"] and not d25a["removed"], d25a
                g25.add_entity("profile", "github:alice", hop=1)
                d25b = g25.record_snapshot()
                assert d25b["added"] == ["profile:github:alice"] and not d25b["removed"], d25b
                diff_out = asyncio.run(run_osint_tool("osint_graph", {"action": "diff"}, root=root15, case="case25"))
                assert "+ profile:github:alice" in diff_out, diff_out

            # 26. Case charter, hypothesis_status, geo/identity/RDAP conflicts, Investigation Log, HTML & ZIP export
            import zipfile
            from .correlate import detect_conflicts
            from .dossier import build_llm_digest
            with OsintGraph(root=root15, case="case26_charter") as g26:
                g26.set_meta("target", "alice_example")
                ch26 = g26.set_charter(
                    goal="Verify account linkage",
                    object="alice_example",
                    hypothesis="Single operator in Berlin",
                    time_range="2020..2025",
                    data_types="social,exif,rdap",
                )
                assert ch26["goal"] == "Verify account linkage" and ch26["time_range"] == "2020..2025"
                p_b, _ = g26.add_entity("profile", "github:alice_example", hop=1, attrs={"display_name": "Alice Example", "location": "Berlin"})
                p_w, _ = g26.add_entity("profile", "x:alice_example", hop=1, attrs={"display_name": "Bob Different"})
                g26.add_entity("geo", "52.2297, 21.0122", hop=1, attrs={"lat": 52.2297, "lon": 21.0122})
                g26.add_entity("domain", "example.org", hop=1, attrs={"prev_registrant": "Old Corp", "registrant": "New Corp"})
                ev26a = save_evidence(b"a", source_family="gh", tier="primary", url="https://github.com/alice_example", root=root15, case="case26_charter")
                ev26b = save_evidence(b"b", source_family="x", tier="primary", url="https://x.com/alice_example", root=root15, case="case26_charter")
                ev26c = save_evidence(b"c", source_family="dork", tier="secondary", url="https://example.org/alice", root=root15, case="case26_charter")
                r26 = g26.add_relation(p_b, p_w, "same_actor", evidence_meta=ev26a, summary="linked")
                g26.add_evidence(ev26b, relation_id=r26, summary="second")
                g26.add_evidence(ev26c, relation_id=r26, summary="third")
                g26.record_critic(r26, "PROMOTE", "verified")
                assert g26.summary()["hypothesis_by_status"]["confirmed"] >= 1

                confs26 = detect_conflicts(g26)
                reasons26 = {c["reason"] for c in confs26}
                assert {"geo_mismatch", "identity_mismatch", "infra_ownership_mismatch"} <= reasons26, confs26

                dig26 = build_llm_digest(g26, max_chars=5000)
                assert "## Confirmed Facts" in dig26 and "## Open Questions & Unverified Hypotheses" in dig26, dig26
                assert "CONTRADICTIONS & CONFLICTS" in dig26, dig26

                exp26 = export_all(g26, root15 / "reports26", root=root15, slug="case26_charter")
                md26 = Path(exp26["md"]).read_text(encoding="utf-8")
                html26 = Path(exp26["html"]).read_text(encoding="utf-8")
                assert "## Contradictions & Conflicts" in md26 and "## Investigation Log" in md26, md26
                assert "<title>OSINT Dossier: case26_charter</title>" in html26, html26
                with zipfile.ZipFile(exp26["zip"]) as zf26:
                    names26 = set(zf26.namelist())
                    assert {"osint_dossier_case26_charter.md", "osint_dossier_case26_charter.html", "graph.db"} <= names26, names26
                    zf26.extract("graph.db", root15 / "unzip26")
                import sqlite3 as _sq
                with _sq.connect(str(root15 / "unzip26" / "graph.db")) as zc:
                    cnt26 = zc.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
                    assert cnt26 >= 4, cnt26

            # 27. Legacy DB hypothesis_status backfill, collector_runs log, RDAP conflicts, render_js, and connector/reddit ingest
            legacy_db = root15 / "legacy.db"
            with _sq.connect(str(legacy_db)) as lc:
                lc.executescript("""
                    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                    CREATE TABLE entities (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, value TEXT NOT NULL, hop INTEGER NOT NULL, noise_reason TEXT NOT NULL DEFAULT '', attrs_json TEXT NOT NULL DEFAULT '{}', first_seen_utc TEXT NOT NULL, UNIQUE(kind, value));
                    CREATE TABLE relations (id INTEGER PRIMARY KEY AUTOINCREMENT, src_id INTEGER NOT NULL, dst_id INTEGER NOT NULL, rel_type TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'LEAD', confidence REAL NOT NULL DEFAULT 0.0, critic_decision TEXT NOT NULL DEFAULT '', critic_reason TEXT NOT NULL DEFAULT '', attrs_json TEXT NOT NULL DEFAULT '{}', UNIQUE(src_id, dst_id, rel_type));
                    CREATE TABLE evidence (id INTEGER PRIMARY KEY AUTOINCREMENT, sha256 TEXT NOT NULL, path TEXT NOT NULL, source_family TEXT NOT NULL, tier TEXT NOT NULL, url TEXT NOT NULL, captured_utc TEXT NOT NULL, relation_id INTEGER, entity_id INTEGER, summary TEXT NOT NULL DEFAULT '');
                    CREATE TABLE collector_runs (collector TEXT NOT NULL, target TEXT NOT NULL, ts TEXT NOT NULL, summary TEXT NOT NULL, PRIMARY KEY (collector, target));
                    INSERT INTO entities(kind, value, hop, first_seen_utc) VALUES ('username', 'alice_example', 0, '2024-01-01T00:00:00Z'), ('profile', 'github:alice_example', 1, '2024-01-01T00:00:00Z');
                    INSERT INTO relations(src_id, dst_id, rel_type, status, confidence) VALUES (1, 2, 'has_profile', 'VERIFIED', 0.95);
                    INSERT INTO evidence(sha256, path, source_family, tier, url, captured_utc, relation_id) VALUES ('abc123', '.qwm/a.txt', 'gh', 'primary', 'https://github.com/alice_example', '2024-01-01T00:00:00Z', 1), ('def456', '.qwm/b.txt', 'dork', 'secondary', 'https://example.org', '2024-01-01T00:00:00Z', 1);
                    INSERT INTO collector_runs VALUES ('github', 'alice_example', '2024-01-01T00:00:00Z', 'github ok');
                """)
            with OsintGraph(db_path=legacy_db, root=root15, case="legacy") as lg:
                assert lg.summary()["hypothesis_by_status"]["confirmed"] == 1
                ldig = build_llm_digest(lg, max_chars=5000)
                assert "## Confirmed Facts" in ldig and "github:alice_example" in ldig, ldig
                lexp = export_all(lg, root15 / "reports_leg", root=root15, slug="legacy")
                lmd = Path(lexp["md"]).read_text(encoding="utf-8")
                assert "collector:github" in lmd and "github ok" in lmd, lmd

            # Genuine collect_rdap conflict + render_js plumbing
            with OsintGraph(root=root15, case="case27_rdap") as g27:
                g27.set_charter(time_range="2020..2025")
                async def rdap_conflict_fetch(url: str, _headers=None):
                    return json.dumps({
                        "ldhName": "example.org",
                        "events": [{"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"}],
                        "entities": [
                            {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Old Org"]]]},
                            {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "New Org"]]]},
                        ],
                    }).encode(), 200, {}
                asyncio.run(collect("rdap", "example.org", g27, None, opsec="semi-passive", root=root15, case="case27_rdap", fetch_fn=rdap_conflict_fetch))
                rconfs = detect_conflicts(g27)
                assert {"timeline_outside_range", "infra_ownership_mismatch"} <= {c["reason"] for c in rconfs}, rconfs
                fp_rjs = asyncio.run(collect("fetch_page", "https://bio.example/p", g27, None, opsec="passive", root=root15, case="case27_rdap", fetch_fn=og_fetch, render_js=True))
                assert fp_rjs["ok"], fp_rjs

            # 28. Role email filtering, site-logo avatar exclusion, and no standalone LEAD clusters
            clues28 = _extract_rich_clues("Contact academyonline@appian.com info@example.org alice@example.org", [])
            assert clues28["emails"] == ["alice@example.org"], clues28["emails"]
            with OsintGraph(root=root15, case="case28_clean") as g28:
                g28.set_meta("target", "alice_example")
                u28, _ = g28.add_entity("username", "alice_example", hop=0)
                p28_lead, _ = g28.add_entity("profile", "kitchen:alice_example", hop=1, attrs={"url": "https://kitchen.example/alice_example", "display_name": "All recipes"})
                ev28 = save_evidence(b"lead", source_family="sweep", tier="primary", url="https://kitchen.example/alice_example", root=root15, case="case28_clean")
                g28.add_relation(u28, p28_lead, "has_profile", evidence_meta=ev28, summary="lead hit")
                g28.add_entity("media", "https://cdn.example/cc-logo.png", hop=1, attrs={"url": "https://cdn.example/cc-logo.png"})
                g28.add_entity("media", "https://cdn.example/real_avatar.jpg", hop=1, attrs={"url": "https://cdn.example/real_avatar.jpg"})
                cls28 = build_actor_clusters(g28)
                assert all("kitchen:alice_example" not in c["profiles"] for c in cls28), cls28
                exp28 = export_all(g28, root15 / "reports28", root=root15, slug="case28_clean")
                md28 = Path(exp28["md"]).read_text(encoding="utf-8")
                assert "cc-logo.png" not in md28 and "real_avatar.jpg" in md28, md28

            # 29. build_llm_digest surfaces display_name, bio, outbound_links, and @tags
            with OsintGraph(root=root15, case="case29_ctx") as g29:
                g29.set_meta("target", "alice_example")
                g29.add_entity(
                    "profile", "github:alice_example", hop=1,
                    attrs={
                        "display_name": "Alice Example",
                        "bio": "Security engineer in Berlin @berlin_sec",
                        "outbound_links": ["https://alice.example.org"],
                        "tags": ["berlin_sec"],
                    },
                )
                dig29 = build_llm_digest(g29, max_chars=6000)
                assert "PROFILES & CONTEXT:" in dig29 and "Alice Example" in dig29, dig29
                assert "Security engineer in Berlin" in dig29 and "@berlin_sec" in dig29 and "https://alice.example.org" in dig29, dig29

            # 30. resolve_search_backend_status offline checks
            from osint_recon import resolve_search_backend_status
            saved_env = {k: os.environ.pop(k, None) for k in ("QWM_SEARXNG_URL", "BRAVE_API_KEY", "SERPER_API_KEY")}
            try:
                st30, _ = resolve_search_backend_status(timeout=0.05)
                assert st30 in ("missing", "searxng_autodetected"), st30
                os.environ["BRAVE_API_KEY"] = "test-brave"
                assert resolve_search_backend_status(timeout=0.05)[0] == "api_key_configured"
            finally:
                for k, v in saved_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

            # 31. parse_synthesis_output keeps sub-blocks in assessment and only pivot bullets in pivots
            from .dossier import parse_synthesis_output
            raw_syn = (
                "ANALYST ASSESSMENT\n"
                "  Summary line\n"
                "CONFIRMED FACTS\n"
                "  - [CONFIRMED] example.org link\n"
                "RECOMMENDED NEXT PIVOTS\n"
                "  - Pivot one\n"
                "  - Pivot two\n"
            )
            a31, p31 = parse_synthesis_output(raw_syn)
            assert "CONFIRMED FACTS" in a31 and "example.org link" in a31 and "Pivot one" not in a31, a31
            assert p31 == ["Pivot one", "Pivot two"], p31

            # 32. auto_build_charter (deterministic, LLM JSON refinement, fallback, manual preservation)
            from .graph import auto_build_charter
            ch_det = asyncio.run(
                auto_build_charter(
                    "alice_example",
                    "instagram: _example_alice_; phone: +15550100200; city: Berlin; 2021..2025",
                    "person",
                )
            )
            assert ch_det["source"] == "auto" and ch_det["time_range"] == "2021..2025", ch_det
            assert "_example_alice_" in ch_det["object"] and "geo" in ch_det["data_types"] and "contacts" in ch_det["data_types"], ch_det

            with OsintGraph(root=root15, case="case32_manual") as g32:
                g32.set_charter(goal="Manual goal", obj="alice_example", hypothesis="H", time_range="2020..2026", data_types="social", source="manual")
                got32 = g32.get_charter()
                assert got32["source"] == "manual" and got32["goal"] == "Manual goal", got32

            # 33. select_auto_pivots prioritization, exclusions, and limit=3 cap
            from .collect import select_auto_pivots
            with OsintGraph(root=root15, case="case33_piv") as g33:
                s33, _ = g33.add_entity("username", "alice_example", hop=0)
                p33, _ = g33.add_entity(
                    "profile", "github:alice_example", hop=1,
                    attrs={
                        "url": "https://github.com/alice_example",
                        "outbound_links": ["https://dot.cards/alice_example", "https://already.example.org/fetched"],
                        "tags": ["alice_alt", "tos", "workshop", "alice_example", "alice_homonym"],
                    },
                )
                h_ok, _ = g33.add_entity("username", "alice_alt", hop=1)
                h_bad, _ = g33.add_entity("username", "alice_homonym", hop=1)
                g33.conn.execute("UPDATE entities SET noise_reason='homonym' WHERE id=?", (h_bad,))
                g33.conn.commit()
                h_extra1, _ = g33.add_entity("username", "extra_one", hop=1)
                h_extra2, _ = g33.add_entity("username", "extra_two", hop=1)
                ev33 = save_evidence("rel", source_family="t33", tier="primary", url="https://example.org/r", ext="txt", root=root15, case="case33_piv")
                g33.add_relation(s33, h_ok, "related_handle", evidence_meta=ev33)
                g33.add_relation(s33, h_extra1, "related_handle", evidence_meta=ev33)
                g33.add_relation(s33, h_extra2, "related_handle", evidence_meta=ev33)
                g33.add_relation(p33, h_bad, "mentions_handle", evidence_meta=ev33)

                cands33 = select_auto_pivots(g33, {"alice_example"}, {"https://already.example.org/fetched"}, limit=3)
                assert len(cands33) == 3, cands33
                assert any(c["kind"] == "url" and c["value"] == "https://dot.cards/alice_example" for c in cands33), cands33
                vals33 = {c["value"] for c in cands33}
                assert "alice_alt" in vals33 and "tos" not in vals33 and "workshop" not in vals33 and "alice_homonym" not in vals33, vals33

                # 34. End-to-end export produces .md, .html, and non-empty valid .zip
                a34, p34 = parse_synthesis_output("ANALYST ASSESSMENT\n  Alice in Berlin.\nRECOMMENDED NEXT PIVOTS\n  - Check alice_alt")
                exp34 = export_all(g33, root15 / "reports34", slug="case33_piv", assessment=a34, next_pivots=p34)
                assert Path(exp34["md"]).is_file() and Path(exp34["html"]).is_file() and Path(exp34["zip"]).is_file(), exp34
                with zipfile.ZipFile(exp34["zip"], "r") as zf:
                    assert "graph.db" in zf.namelist() and any(n.endswith(".html") for n in zf.namelist()), zf.namelist()

            # 35. Phase 1: correlate_anchors promotes reciprocal link to VERIFIED without critique_all; digest includes snippets & hudsonrock
            with OsintGraph(root=root15, case="case35_ver") as g35:
                g35.set_meta("target", "alice_example")
                g35.add_entity("profile", "threads:alice_example", hop=1, attrs={"url": "https://www.threads.net/@alice_example", "bio_links": ["https://instagram.com/alice_example/"]})
                g35.add_entity("profile", "instagram:alice_example", hop=1, attrs={"url": "https://www.instagram.com/alice_example/"})
                c35 = correlate_anchors(g35, "")
                assert c35["linked_promotions"] == 1, c35
                ver_rels = [r for r in g35.list_relations() if r["status"] == "VERIFIED" and r["hypothesis_status"] == "confirmed"]
                assert ver_rels, g35.list_relations()
                dig35 = build_llm_digest(
                    g35,
                    case_data={
                        "dorks": [{"extracted": {"hits": [{"title": "Alice Hit", "url": "https://example.org/a", "snippet": "Berlin security snippet"}]}}],
                        "connectors": {"hudsonrock": {"status": "ok", "emails": ["alice@example.org"], "domains": ["example.org"], "records": [{"date_compromised": "2024-01-01"}]}},
                    },
                    max_chars=10000,
                )
                assert "Berlin security snippet" in dig35, dig35
                assert "BREACH & CONNECTOR FINDINGS:" in dig35 and "alice@example.org" in dig35 and "example.org" in dig35, dig35

            # 36. Context/Relevance Gate quarantines conflicting homonym & blocks auto-pivot
            from .gate import apply_relevance_gate, score_entity_relevance
            from .transforms import classify_entity

            brief_ctx36 = {"names": {"alice"}, "locations": {"berlin"}, "scripts": {"latin"}, "handles": {"alice_example"}}
            sc_ok, _ = score_entity_relevance({"display_name": "Alice Berlin", "bio": "Engineer in Berlin"}, brief_ctx36, is_exact_seed_handle=True)
            sc_bad, _ = score_entity_relevance({"display_name": "田中 太郎", "bio": "Tokyo developer"}, brief_ctx36, is_exact_seed_handle=False)
            assert sc_ok >= 0.4 and sc_bad < 0.0, (sc_ok, sc_bad)

            with OsintGraph(root=root15, case="case36_gate") as g36:
                g36.set_meta("target", "alice_example")
                g36.set_meta("operator_brief", "city: Berlin")
                g36.add_entity("profile", "x:other_person", hop=1, attrs={"display_name": "田中 太郎", "bio": "Tokyo", "outbound_links": ["https://dot.cards/other_person"]})
                g36.add_entity("profile", "github:alice_example", hop=1, attrs={"display_name": "Alice Berlin", "bio": "Berlin"})
                g_res36 = apply_relevance_gate(g36)
                assert g_res36["quarantined"] == 1 and g_res36["passed"] >= 1, g_res36
                cands36 = select_auto_pivots(g36, {"alice_example"}, set(), limit=3)
                assert all("other_person" not in c["value"] for c in cands36), cands36

            # 37. Entity classifier covers all typed transform kinds
            assert classify_entity("alice@example.org") == "email"
            assert classify_entity("+15550100200") == "phone"
            assert classify_entity("bc1qexample0000000000000000000000000000000") == "crypto_addr"
            assert classify_entity("https://github.com/alice_example/repo") == "repo"
            assert classify_entity("https://example.org/page") == "url"
            assert classify_entity("example.org") == "domain"
            assert classify_entity("192.0.2.1") == "ip"
            assert classify_entity("alice_example") == "username"

            # 38. Shared platform exclusion, exact-handle name mismatch penalty, Meta namespace correlation
            from .transforms import is_shared_platform_domain
            assert is_shared_platform_domain("dot.cards") and is_shared_platform_domain("linktr.ee")
            assert not is_shared_platform_domain("example.org")

            sc_bob, r_bob = score_entity_relevance({"display_name": "Bob Smith - Poe", "bio": ""}, brief_ctx36, is_exact_seed_handle=True)
            assert sc_bob < 0.0 and "name_mismatch" in r_bob, (sc_bob, r_bob)
            sc_init, r_init = score_entity_relevance({"display_name": "Disha D", "bio": ""}, brief_ctx36, is_exact_seed_handle=True)
            assert sc_init < 0.0 and "name_mismatch" in r_init, (sc_init, r_init)

            with OsintGraph(root=root15, case="case38_meta") as g38:
                g38.add_entity("profile", "instagram:_example_alice_", hop=1, attrs={"url": "https://www.instagram.com/_example_alice_/", "display_name": "@_example_alice_ (instagram, brief lead)"})
                g38.add_entity("profile", "threads:_example_alice_", hop=1, attrs={"url": "https://www.threads.net/@_example_alice_", "display_name": "@_example_alice_ (threads, brief lead)"})
                c38 = correlate_anchors(g38, "")
                assert c38["linked_promotions"] == 1, c38
                assert any(r["rel_type"] == "same_actor" and r["status"] in ("HYPOTHESIS", "VERIFIED") for r in g38.list_relations()), g38.list_relations()

            # 39. Meta OG link/name VERIFIED promotion, flat dHash skip, and deterministic_critic REFUTE on uncorroborated telegram
            from .correlate import deterministic_critic

            with OsintGraph(root=root15, case="case39_critic") as g39:
                g39.set_meta("target", "alice_example")
                g39.set_meta("operator_brief", "name: Alice Example, city: Berlin, instagram: _example_alice_, threads: _example_alice_")
                u39, _ = g39.add_entity("username", "alice_example", hop=0)
                g39.add_entity(
                    "profile",
                    "threads:_example_alice_",
                    hop=1,
                    attrs={
                        "url": "https://www.threads.net/@_example_alice_",
                        "display_name": "Alice Example",
                        "outbound_links": ["https://www.instagram.com/_example_alice_/"],
                        "source": "operator_brief",
                    },
                )
                g39.add_entity(
                    "profile",
                    "instagram:_example_alice_",
                    hop=1,
                    attrs={
                        "url": "https://www.instagram.com/_example_alice_/",
                        "display_name": "Alice Example",
                        "source": "operator_brief",
                    },
                )
                p_tg_bad, _ = g39.add_entity(
                    "profile",
                    "telegram:alice_example",
                    hop=1,
                    attrs={
                        "url": "https://t.me/alice_example",
                        "display_name": "Null",
                        "avatar_dhash": "dhash:8080808000808080",
                    },
                )
                ev39 = save_evidence("tg probe", source_family="username_enum", tier="primary", url="https://t.me/alice_example", ext="txt", root=root15, case="case39_critic")
                g39.add_relation(u39, p_tg_bad, "has_profile", evidence_meta=ev39, summary="uncorroborated tg")

                # Explicit brief social profiles are prioritized by select_auto_pivots(limit=6)
                cands39 = select_auto_pivots(g39, {"alice_example", "_example_alice_"}, set(), limit=6)
                assert any("instagram.com/_example_alice_" in c["value"] for c in cands39), cands39
                assert any("threads.net/@_example_alice_" in c["value"] for c in cands39), cands39

                correlate_anchors(g39, g39.get_meta("operator_brief", ""))
                crit39 = deterministic_critic(g39, g39.get_meta("operator_brief", ""))
                assert crit39["refuted"] >= 1, crit39
                rels39 = g39.list_relations()
                assert any(r["rel_type"] == "same_actor" and r["status"] == "VERIFIED" and r["hypothesis_status"] == "confirmed" for r in rels39), rels39
                assert any(r["rel_type"] == "has_profile" and r["dst_value"] == "telegram:alice_example" and r["status"] == "REFUTED" for r in rels39), rels39
                tg_ent = g39.get_entity("profile", "telegram:alice_example")
                assert tg_ent and (tg_ent.get("attrs") or {}).get("avatar_flat") is True, tg_ent

    print("osint selftest ok")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(prog="python -m qwm.osint")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest()

"""Built-in interactive and CLI guide for qwm OSINT mode (`qwm --osint-guide` / `/osint-guide`)."""

_GUIDE = """\
qwm OSINT Guide
===============
Deterministic multi-wave OSINT/SOCMINT engine with isolated case storage
(.qwm/osint/<slug>/), SHA-256 Chain-of-Custody evidence, conflict detection,
and single-call LLM synthesis.

1. QUICKSTART WORKFLOW
----------------------
  Single-command autonomous flow:
    1) /opsec passive
    2) /osint alice_example instagram: _example_alice_; city: Berlin; phone: +15550100200; 2022..2026

  qwm automatically builds the Case Charter (source=auto), runs Wave 1/2 sweep,
  executes a bounded auto-pivot (up to 3 new bio-card URLs or @handles), runs
  correlate_anchors + detect_conflicts, synthesizes in one LLM call (<= 10 KB),
  and exports .md, .html, .json, .graphml, and .zip reports.

  Optional manual overrides:
    /case goal="Verify footprint" object="alice_example" hypothesis="Single operator" time_range="2022..2026" data_types="social,docs,media"
    /pivot <value> [--type email|phone|domain|url|username|repo|crypto_addr|ip]

  Smart /pivot auto-classifies handles, emails, phones, domains, URLs, repos,
  crypto addresses (BTC/ETH), and IPs, then dispatches typed passive transforms
  (RDAP/DNS/CT/Wayback/web_surface JS bundle scan, GitHub commit author emails,
  document metadata, and BTC counterparty tracing with dust filtering).

  CLI shortcut:
    qwm --mode osint --opsec passive --max-hops 2
    qwm --osint alice_example --opsec passive

2. REPL COMMANDS
----------------
  /osint <target> [brief]   run Wave 1/2/3 sweep, correlate, synthesize, export dossier
  /case [k=v ...]           show or set Case Charter (goal, object, hypothesis, time_range, data_types)
  /pivot <handle_or_url>    targeted mini-sweep (username_enum + social_dork or fetch_page) + re-export
  /brief [text|clear]       show, append, or clear unverified operator hints in graph.db
  /opsec [tier]             show or set OPSEC mode (passive | semi-passive | active)
  /scope <text>             set authorized scope (or /scope - to clear)
  /dossier [dir]            re-export Markdown, HTML, JSON, GraphML, and ZIP bundle
  /osint-guide              print this reference

3. PIPELINE & VERIFICATION
--------------------------
  Wave 1   Parallel seed sweep: explicit brief handles + permutations across 677
           manifests (extended tier with soft-404/login/captcha gating), batched
           social/document/Telegram dorks, phone & email checks, Reddit JSON,
           and optional key-gated connectors.
  Wave 2   Auto-pivot bio/social URLs, download real avatars (logo/placeholder
           assets excluded), compute perceptual dHash, probe new emails/phones.
  Wave 3   Recursive @tag handle pivot (up to 5 discovered handles) across
           high-signal platforms and targeted dorks.
  Correlate  Matches same_avatar (dHash dist <= 4), promotes self-linked profiles,
             quarantines regional/script homonyms, and detects geo (>100 km),
             identity, timeline, and RDAP ownership conflicts.
  Synthesis  Single LLM completion on a compact <= 10 KB Investigation Digest
             strictly separating Confirmed Facts from Open Questions.

  Status labels:
    VERIFIED      2+ primary + 1 secondary (or 3 primary for infra) + critic PROMOTE
    HYPOTHESIS    2+ distinct source_family entries (hypothesis_status=open)
    LEAD          1 source_family entry (shown in leads table, not Actor Clusters)
    REFUTED       contradicted / critic REFUTE
    QUARANTINED   noise_reason=homonym (excluded from primary cluster & geography)

4. SEARCH BACKENDS, SESSIONS & API KEYS
---------------------------------------
  Search backend priority:
    1) QWM_SEARXNG_URL              self-hosted SearXNG JSON endpoint (auto-detects http://127.0.0.1:8888)
    2) BRAVE_API_KEY / SERPER_API_KEY  official search APIs
    3) HTTP fallbacks               ddg_html -> ddg_lite -> bing -> mojeek -> startpage -> yandex
    4) Headless Playwright          enabled unless QWM_BROWSER_SEARCH=0 (up to 6 blocked dorks)

  Local SearXNG setup (run /searxng anytime to check or reprint):
    sudo systemctl start docker
    mkdir -p ~/.config/searxng && printf 'use_default_settings: true\nserver:\n  secret_key: "%s"\n  limiter: false\nsearch:\n  formats: [html, json]\n' "$(openssl rand -hex 32)" > ~/.config/searxng/settings.yml
    docker run -d --name searxng -p 127.0.0.1:8888:8080 -v ~/.config/searxng/settings.yml:/etc/searxng/settings.yml:ro searxng/searxng:latest
    export QWM_SEARXNG_URL="http://127.0.0.1:8888"

  Session cookies (optional):
    ~/.config/qwm/osint_sessions.json
    Keys: instagram_sessionid, x_auth_token, linkedin_li_at

  Optional connector keys (gracefully skipped when unset):
    INTELX_API_KEY              two-step Intelligence X search
    OPENCORPORATES_API_KEY      OpenCorporates company/officer lookup
    SECURITYTRAILS_API_KEY      SecurityTrails passive DNS history
    VT_API_KEY                  VirusTotal passive DNS resolutions
    SHODAN_API_KEY              enriches zero-key Shodan InternetDB
    HIBP_API_KEY                Have I Been Pwned breach checks
    TG_API_ID / TG_API_HASH     optional Telethon phone contact resolver

5. OUTPUTS & RESULT VIEWERS
---------------------------
  Case workspace (preserved by qwm --clean):
    .qwm/osint/<slug>/graph.db           SQLite WAL graph + FTS5 evidence index
    .qwm/osint/<slug>/evidence/<sha>.*   immutable raw artifacts (0o600)

  Exported deliverables:
    reports/osint_dossier_<slug>.md      Markdown dossier + Investigation Log + Chain of Custody
    reports/osint_dossier_<slug>.html    self-contained HTML report (inline CSS)
    reports/osint_graph_<slug>.json      full JSON snapshot
    reports/osint_graph_<slug>.graphml   GraphML 1.0 XML (Gephi / yEd / Cytoscape)
    reports/osint_case_<slug>.zip        ZIP bundle (reports + consistent graph.db + evidence/)

  Commands to inspect results:
    less reports/osint_dossier_<slug>.md
    xdg-open reports/osint_dossier_<slug>.html
    Open reports/osint_graph_<slug>.graphml in Gephi or yEd
    sqlite3 -header -column .qwm/osint/<slug>/graph.db "SELECT id, status, hypothesis_status, rel_type FROM relations;"
    unzip -l reports/osint_case_<slug>.zip
    qwm --clean   (removes .qwm/osint_cache/ and SAST artifacts; keeps .qwm/osint/<slug>/)
"""


def format_osint_guide() -> str:
    """Return the copy-pasteable OSINT usage guide, workflow, and result-viewing instructions."""
    return _GUIDE.rstrip("\n")

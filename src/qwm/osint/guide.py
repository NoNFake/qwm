"""Built-in interactive and CLI guide for qwm OSINT mode (`qwm --osint-guide` / `/osint-guide`)."""

_GUIDE = """\
qwm OSINT Guide
===============
Interactive, LLM-driven OSINT investigation mode with per-target case isolation
(.qwm/osint/<slug>/), Chain-of-Custody SHA-256 artifacts, OPSEC tool gating,
and an adversarial Defense Counsel critic.

1. Quick Start (copy & run)
---------------------------
  # Interactive chat: switch into isolated OSINT case & run autonomous pivot loop
  qwm
  > /osint @<redacted>

  # CLI autonomous OSINT investigation (uses LLM pivoting when QWM_API_KEY is set;
  # falls back to deterministic passive collectors + dossier export when unset)
  qwm --osint @<redacted> --opsec passive

  # Domain reconnaissance (passive + RDAP/DNS) + interactive follow-ups in REPL
  qwm --osint example.com --opsec semi-passive --scope "*.example.com"

  # Open interactive OSINT mode directly with hop budget = 2
  qwm --mode osint --opsec passive --scope "*.example.com" --max-hops 2

2. OPSEC Tiers & Collectors
---------------------------
  Tier           Target Contact   Model Tools Allowed        Collectors
  ------------   --------------   ------------------------   ------------------------------------------
  passive        Zero (3rd-party  osint_collect/graph/       handle_variants, username_enum (38+ core sites +
                 APIs & platforms critic/dossier, read_file, maigret/sherlock), web_search, social_dork,
                 only)            search (NO bash/write)     fetch_page (3rd-party), media_probe (dHash +
                                                             EXIF GEOINT), email_intel (Gravatar/Keybase/
                                                             GitHub commits/PGP/service checks/holehe),
                                                             phone_intel (phonenumbers + pivot URLs + dorks),
                                                             breach_check (HIBP/HudsonRock/pastes), shodan
                                                             (InternetDB), wayback (+ archive.ph timemap),
                                                             crtsh, github, gitlab, pgp, git_local, gravatar
  semi-passive   DNS/RDAP         Same as passive            + rdap, dns
  active         Direct HTTP      Same + bash (scope-gated)  + http_trackers, direct fetch_page

  PGP automatically queries keys.openpgp.org for emails/keyIDs (with fallback to
  keyserver.ubuntu.com) and keyserver.ubuntu.com directly for handles.
  Optional keys: HIBP_API_KEY (for breach_check), SHODAN_API_KEY (enriches shodan InternetDB).
  Even if bash is enabled in active mode, QWM_OPSEC=passive blocks non-passive hosts.

3. 4-Phase Autonomous Investigative Workflow
--------------------------------------------
  Inside REPL (`/osint <target>`) or CLI (`qwm --osint <target>`):
    1) Discovery:   person mode: handle_variants -> username_enum (38+ platforms + maigret/sherlock)
                    -> social_dork -> github, gitlab, pgp; email_intel & breach_check on emails;
                    phone_intel on phone numbers;
                    infra mode: crtsh, wayback (+ archive.ph timemap), shodan (non-CDN IPs), rdap, dns
    2) Deep Read:   fetch_page reads profiles, t.me/s/<handle> posts, bio-aggregators & search hits;
                    media_probe computes avatar dHash, extracts EXIF GPS/device anchors, and dossier
                    generates one-click Yandex/Google Lens/TinEye reverse-image links
    3) Pivoting:    osint_graph(action="pivots") enforces --max-hops and noise filtering;
                    links same-person accounts via rel_type="same_actor" / "alias_of"
    4) Critique:    osint_critic falsifies homonyms/CDNs -> osint_dossier exports reports/
                    and summarizes Subject Assessment, Contacts, Geography, Social Circle & SHA-256.

  Useful REPL commands: /osint <target>, /opsec <tier>, /scope <text>, /dossier, /osint-guide

4. Proof Standard (Berkeley Protocol)
-------------------------------------
  Status       Deterministic Graph Rule
  ----------   ------------------------------------------------------------------
  LEAD         1 source_family (echoes from same source_family do NOT stack)
  HYPOTHESIS   2 distinct source_family entries
  VERIFIED     Critic PROMOTE + 3 distinct primary source_family (infra/domains)
               OR Critic PROMOTE + 2 primary + 1 secondary (people/accounts/PGP/profile)
  REFUTED      Critic REFUTE (CDN, shared NS/MX, parked domain, homonym collision)

  Auto-noise entities (Cloudflare/Fastly IPs, 1.1.1.1/8.8.8.8, noreply emails,
  gmail.com, cloudflare.com) stay in the graph for context but cannot pivot further.

5. Case Isolation & Generated Files
-----------------------------------
  Each target gets its own isolated workspace (no cross-target bleed):
    .qwm/osint/<slug>/graph.db           SQLite WAL entity/relation/evidence database
    .qwm/osint/<slug>/evidence/<sha>.*   raw immutable responses (0o600, symlink-safe)
    reports/osint_dossier_<slug>.md      Markdown dossier with Chain-of-Custody OK/MISMATCH table
    reports/osint_graph_<slug>.json      full JSON export (meta, summary, entities, relations, evidence)
    reports/osint_graph_<slug>.graphml   GraphML 1.0 XML for visual graph analysis

6. How to View & Inspect Results
--------------------------------
  # Read the Markdown dossier
  less reports/osint_dossier_<slug>.md

  # Filter verified & cross-actor relations from JSON
  jq '.summary, (.relations[] | select(.status == "VERIFIED" or .rel_type == "same_actor"))' \\
    reports/osint_graph_<slug>.json

  # Query the SQLite graph directly
  sqlite3 -header -column .qwm/osint/<slug>/graph.db \\
    "SELECT id, status, rel_type, printf('%.2f', confidence) AS conf, critic_reason FROM relations;"

  # Visualize pivots & clusters
  Open reports/osint_graph_<slug>.graphml in Gephi, yEd, Cytoscape, or Maltego.

  # Clean HTTP cache without touching your investigations
  qwm --clean     (removes .qwm/osint_cache/ and SAST scan files; KEEPS .qwm/osint/<slug>/)
"""


def format_osint_guide() -> str:
    """Return the copy-pasteable OSINT usage guide, workflow, and result-viewing instructions."""
    return _GUIDE.rstrip("\n")

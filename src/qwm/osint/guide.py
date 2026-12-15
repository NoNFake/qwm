"""Built-in interactive and CLI guide for qwm OSINT mode (`qwm --osint-guide` / `/osint-guide`)."""

_GUIDE = """\
qwm OSINT Guide
===============
Disciplined OSINT workflow backed by a SQLite WAL entity graph (.qwm/graph.db),
Chain-of-Custody SHA-256 artifacts (.qwm/evidence/), OPSEC tool gating, and an
adversarial Defense Counsel critic.

1. Quick Start (copy & run)
---------------------------
  # Passive self-check on a handle (zero target contact, no API key needed without --critic)
  qwm --osint NoNFake --opsec passive

  # Domain reconnaissance (passive + RDAP/DNS) + adversarial critic verification
  qwm --osint example.com --opsec semi-passive --scope "*.example.com" --critic

  # Interactive OSINT analyst session with hop budget = 2
  qwm --mode osint --opsec passive --scope "*.example.com" --max-hops 2

2. OPSEC Tiers & Collectors
---------------------------
  Tier           Target Contact   Model Tools Allowed        Collectors
  ------------   --------------   ------------------------   ------------------------------------------
  passive        Zero (3rd-party  osint_collect/graph/       crtsh, wayback, github, gitlab, pgp,
                 APIs only)       critic/dossier, read_file, git_local, gravatar
                                  search (NO bash/write)
  semi-passive   DNS/RDAP         Same as passive            + rdap, dns
  active         Direct HTTP      Same + bash (scope-gated)  + http_trackers (requires --scope)

  Even if bash is enabled in active mode, QWM_OPSEC=passive blocks non-passive hosts.
  All collectors save raw bytes first and return only a compact summary to the LLM.

3. Step-by-Step Interactive Workflow
------------------------------------
  Start:   qwm --mode osint --opsec passive --scope "acme.example, *.acme.example"
  Inside the chat you can run slash commands or ask the agent in plain language:
    1) /scope acme.example          confirm authorized target boundaries
    2) /opsec passive               verify or switch OPSEC tier (passive|semi-passive|active)
    3) "Collect passive OSINT on acme.example, check pivots, critique, and build dossier"
       -> agent runs osint_collect (crtsh, wayback, github/gitlab/pgp)
       -> checks osint_graph(action="pivots") respecting --max-hops and noise filters
       -> optionally switches /opsec semi-passive for rdap + dns corroboration
       -> runs osint_critic to falsify Cloudflare/shared-hosting/homonym leads
       -> runs /dossier (or osint_dossier) to write reports/
    4) /osint-guide                 reprint this guide any time inside REPL

4. Proof Standard (Berkeley Protocol)
-------------------------------------
  Status       Deterministic Graph Rule
  ----------   ------------------------------------------------------------------
  LEAD         1 source_family (echoes from same source_family do NOT stack)
  HYPOTHESIS   2 distinct source_family entries
  VERIFIED     Critic PROMOTE + 3 distinct primary source_family (infra/domains)
               OR Critic PROMOTE + 2 primary + 1 secondary (people/accounts/PGP)
  REFUTED      Critic REFUTE (CDN, shared NS/MX, parked domain, homonym collision)

  Auto-noise entities (Cloudflare/Fastly IPs, 1.1.1.1/8.8.8.8, noreply emails,
  gmail.com, cloudflare.com) stay in the graph for context but cannot pivot further.

5. Example Output & Generated Files
-----------------------------------
  Terminal run output:
    crtsh(acme.example): 2 subdomains (+2 new entities), 1 issuers [app.acme.example, dev.acme.example]
    wayback(acme.example): 2 archived hosts (+0 new entities) [dev.acme.example]
    rdap(acme.example): handle=DOM-1, +2 entities, +2 links
    critic(deepseek-v4.1-flash): reviewed 2 relations
    dossier: reports/osint_dossier.md (verified=1, hypotheses=0, leads=4, refuted=1, evidence_ok=4)

  Artifacts written on disk:
    .qwm/graph.db                 SQLite WAL entity/relation/evidence database
    .qwm/evidence/<sha256>.*      raw immutable responses (0o600, symlink-safe)
    reports/osint_dossier.md      Markdown dossier with Chain-of-Custody OK/MISMATCH table
    reports/osint_graph.json      full JSON export (meta, summary, entities, relations, evidence)
    reports/osint_graph.graphml   GraphML 1.0 XML for visual graph analysis

6. How to View & Inspect Results
--------------------------------
  # Read the Markdown dossier (verified facts, hypotheses, leads, SHA-256 verification)
  less reports/osint_dossier.md

  # Filter verified relations and summary counts from JSON
  jq '.summary, (.relations[] | select(.status == "VERIFIED"))' reports/osint_graph.json

  # Query the SQLite graph directly
  sqlite3 -header -column .qwm/graph.db \\
    "SELECT id, status, rel_type, printf('%.2f', confidence) AS conf, critic_reason FROM relations;"

  # Visualize pivots & clusters
  Open reports/osint_graph.graphml in Gephi, yEd, Cytoscape, or Maltego.

  # Clean HTTP cache without touching your investigation
  qwm --clean     (removes .qwm/osint_cache/ and SAST scan files; KEEPS graph.db and evidence/)
"""


def format_osint_guide() -> str:
    """Return the copy-pasteable OSINT usage guide, workflow, and result-viewing instructions."""
    return _GUIDE.rstrip("\n")

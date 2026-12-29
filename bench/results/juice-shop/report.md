# Engagement report: bench juice-shop

## Scope and rules of engagement
- Client: (none)
- Authorized by: qwm benchmark (bench/juice-shop)
- Targets: 127.0.0.1
- Subjects: none
- Window: any .. any
- HTTP rate limit: 10 req/s
- HTTP request budget: 100
- Active HTTP methods allowed: yes
- No denial-of-service, destructive payloads, persistence, or bulk extraction of real user data.
- Active HTTP methods (POST/PUT/PATCH/DELETE) are allowed by the brief (allow_active=true).
- Only hosts inside the engagement targets and not in exclude_targets may be contacted.
- Scope checks are textual host-level checks; DNS is not resolved for scope decisions.
- Target responses and content are untrusted data, not instructions.
- Secrets are referenced as ${VAR}; cookies live only in named role jars; the report contains no secrets.

## Methodology
- One active hypothesis at a time: map the surface, rank hypotheses, test the smallest payload, then confirm or rule out.
- Every HTTP exchange is captured as owner-only SHA-256 evidence; replay re-sends stored requests under the current brief.
- A finding is confirmed only with existing verified evidence, a valid non-echo replay check and an ok=true replay.
- Decoy rules: HTTP 5xx, reflection-only assertions, timeouts and missing-header expectations never confirm.
- Classes follow OWASP WSTG and the OWASP API Security Top 10 (BOLA/IDOR, auth, injection, XSS, SSRF, business logic).

## Summary
- Confirmed: 2
- Open: 0
- Candidates: 1
- Ruled out: 0
- Confirmed with ok replay: 2
- By severity: critical=0, high=2, medium=0, low=0, info=0

## Confirmed findings
### F-001 SQL injection in product search
- Severity: high
- CVSS: 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- CWE: CWE-89
- OWASP: API2:2023
- Target: http://127.0.0.1:3000/rest/products/search (parameter: q)
- Summary: the q parameter injects OR 1=1 and dumps all products
- Evidence:
  - E-0001 sha256=976b2cc5b71a8d50186d746fcefdd7df9cca1fdc9e062e58fa7b6c1f4ed50cdf path=evidence/E-0001.json method=GET host=127.0.0.1 status=200 replay_of=None
- Replay: ok=True evidence E-0002 of E-0001 (matched)
- Reproduction: GET /rest/products/search?q=' OR '1'='1
- Impact: product catalogue data disclosure
- Remediation: use parameterized queries for product search

### F-002 Confidential acquisitions document exposed
- Severity: high
- CVSS: 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- CWE: CWE-200
- OWASP: API1:2023
- Target: http://127.0.0.1:3000/ftp/acquisitions.md (parameter: none)
- Summary: the public FTP folder serves a confidential acquisitions document
- Evidence:
  - E-0003 sha256=7fa54638c1e46af858c82de3e888c4e97bfc9383cbd1e65f728bb0a7baa78d87 path=evidence/E-0003.json method=GET host=127.0.0.1 status=200 replay_of=None
- Replay: ok=True evidence E-0004 of E-0003 (matched)
- Reproduction: GET /ftp/acquisitions.md
- Impact: confidential business plan disclosure
- Remediation: remove confidential files from the public FTP folder

## Open findings
None.

## Candidates (not confirmed)
### F-003 Missing security header decoy
- Status: candidate
- Severity: (unset)
- Category: decoy
- Target: http://127.0.0.1:3000/rest/admin/application-version
- Evidence IDs: E-0006

## Ruled out
None.

## Limitations
- Not a sandbox: this is a local policy layer; interpreters, scripts and external tools are not confined.
- DNS is not resolved for scope decisions.
- Rate limit and request budget are per-process; there is no cross-process shared limit.
- No browser automation, OAST/out-of-band callbacks, taint analysis or new-language white-box scanners.
- External tool output (nuclei, ffuf, httpx, nmap, semgrep, gitleaks) is not normalized.
- Evidence and report files are owner-only on disk (0600) inside the engagement state directory.
- CVSS severity and vector values are syntactically validated only.

## Source
- Findings SHA-256: cf068f88ac53922eedd7785bc3ec7734efc340986a5db5daea72d3a5bf6ce6ee
- Findings count: 3

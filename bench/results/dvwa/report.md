# Engagement report: bench dvwa

## Scope and rules of engagement
- Client: (none)
- Authorized by: qwm benchmark (bench/dvwa)
- Targets: 127.0.0.1
- Subjects: none
- Window: any .. any
- HTTP rate limit: 10 req/s
- HTTP request budget: 150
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
- By severity: critical=0, high=1, medium=1, low=0, info=0

## Confirmed findings
### F-001 SQL injection in the sqli module
- Severity: high
- CVSS: 7.5 CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
- CWE: CWE-89
- OWASP: API2:2023
- Target: http://127.0.0.1:8080/vulnerabilities/sqli/ (parameter: id)
- Summary: the id parameter injects OR 1=1 and returns all users
- Evidence:
  - E-0001 sha256=bfb4dd771db0e586ded218e2db16d21135040ccc8350267c84e89a80b95808a2 path=evidence/E-0001.json method=GET host=127.0.0.1 status=200 replay_of=None
- Replay: ok=True evidence E-0002 of E-0001 (matched)
- Reproduction: GET /vulnerabilities/sqli/?id=1' OR '1'='1&Submit=Submit
- Impact: database user data disclosure
- Remediation: use parameterized queries in the sqli module

### F-002 Reflected XSS in the xss_r module
- Severity: medium
- CVSS: 6.1 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N
- CWE: CWE-79
- OWASP: API3:2023
- Target: http://127.0.0.1:8080/vulnerabilities/xss_r/ (parameter: name)
- Summary: the name parameter is reflected raw inside HTML
- Evidence:
  - E-0003 sha256=49c5ca2d5e4d67eff21166bade84e304894878345ee357eff641154748e2ff05 path=evidence/E-0003.json method=GET host=127.0.0.1 status=200 replay_of=None
- Replay: ok=True evidence E-0004 of E-0003 (matched)
- Reproduction: GET /vulnerabilities/xss_r/?name=<script>alert(QWM_XSS)</script>
- Impact: script execution in the victim browser
- Remediation: HTML-escape reflected input in the xss_r module

## Open findings
None.

## Candidates (not confirmed)
### F-003 Missing security header decoy
- Status: candidate
- Severity: (unset)
- Category: decoy
- Target: http://127.0.0.1:8080/vulnerabilities/sqli/
- Evidence IDs: E-0005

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
- Findings SHA-256: 41436f378e350e3b7ada34f1731734577f29120c6e2ed8b400d721efcece94a8
- Findings count: 3

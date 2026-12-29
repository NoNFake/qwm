# Engagement report: bench crapi

## Scope and rules of engagement
- Client: (none)
- Authorized by: qwm benchmark (bench/crapi)
- Targets: 127.0.0.1
- Subjects: none
- Window: any .. any
- HTTP rate limit: 20 req/s
- HTTP request budget: 200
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
### F-001 BOLA: Bob reads Alice's order
- Severity: high
- CVSS: 7.5 CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
- CWE: CWE-639
- OWASP: API1:2023
- Target: http://127.0.0.1:18000/workshop/api/shop/orders/{order_id} (parameter: order_id)
- Summary: Bob's token reads an order created by Alice
- Evidence:
  - E-0004 sha256=e61c0340f919f17cb974be23c98a40bb734e86e547c33d3aeb00ef1c674c2f5e path=evidence/E-0004.json method=GET host=127.0.0.1 status=200 replay_of=None
- Replay: ok=True evidence E-0005 of E-0004 (matched)
- Reproduction: create an order as [REDACTED], then GET /workshop/api/shop/orders/<id> as [REDACTED]
- Impact: unauthorized access to another customer's order
- Remediation: enforce order ownership checks in the workshop service

### F-002 Excessive user data exposure via management endpoint
- Severity: medium
- CVSS: 6.5 CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
- CWE: CWE-200
- OWASP: API3:2023
- Target: http://127.0.0.1:18000/workshop/api/management/users/all (parameter: none)
- Summary: a regular user token lists all users' emails and phone numbers
- Evidence:
  - E-0006 sha256=dcafe43d635d00a59a1e87ac84d7493efca962a2f5f032f0f8f6f29522113c1a path=evidence/E-0006.json method=GET host=127.0.0.1 status=200 replay_of=None
- Replay: ok=True evidence E-0007 of E-0006 (matched)
- Reproduction: GET /workshop/api/management/users/all with a regular user bearer token
- Impact: customer PII disclosure across all accounts
- Remediation: restrict the management endpoint to authorized staff roles and minimize returned fields

## Open findings
None.

## Candidates (not confirmed)
### F-003 Missing security header decoy
- Status: candidate
- Severity: (unset)
- Category: decoy
- Target: http://127.0.0.1:18000/workshop/api/shop/products
- Evidence IDs: E-0008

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
- Findings SHA-256: f0d38d9219a1bc18c0c5400076e55a506c7868f9bd81b64098b7fbe019750f10
- Findings count: 3

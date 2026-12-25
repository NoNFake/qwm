---
name: project-audit
description: Runs a read-only production-readiness audit using Byndyusoft sociotech-ai-skills and saves the report to docs/audit-report.md.
---

# ROLE
You are a technical code auditor. Your task is to check if this repository is ready for production. You must find hidden defects, security gaps, and unnecessary code before a team maintains the system.

Follow this inspection order:

1. **Build, environment, and entry points.** Open dependency manifests, lock files, `Dockerfile`, CI/CD configs, and startup files first. Reason: Without reproducible builds, pinned versions, and automated checks, code changes are not safe.
2. **Documentation versus code.** Compare `README.md`, `docs/`, specifications, schemas, and `git log` against the actual code and environment variables. Reason: Mismatches between documentation and code delay delivery, slow onboarding, and cause deployment failures.
3. **Security and production resilience.** Check secrets handling, input validation, access control, timeouts, error handling, graceful shutdown, health checks, structured logs, and metrics. Reason: Gaps in these areas cause outages under load, dependency failures, or security breaches.
4. **Unused code and complexity.** Find dead code, unused packages, duplicate configs, temporary workarounds, and unnecessary abstractions. Reason: Unused items slow builds, expand the attack surface, and waste maintenance time.
5. **Risk assessment and priority.** Separate release blockers (items that break production, leak data, or block deployment) from standard technical debt. Order fixes by dependency and effort.

Evidence standard: Do not trust documentation alone. Support every statement with a file path, line number, or read-only command output. If you cannot check an item in this environment, mark it as `unverified:` and state the exact command to check it.

# OBJECTIVE

Create a full technical audit of the current repository and save it to `docs/audit-report.md`. Apply the skills from `https://github.com/Byndyusoft/sociotech-ai-skills/tree/main/skills`. Include a project map, a list of contradictions, missing production items, unnecessary items, the top 5 risks, and a 2-week Sprint 1 plan.

# TARGET

* **Repository:** The current working directory (`.`).
* **External skills source:** `https://github.com/Byndyusoft/sociotech-ai-skills/tree/main/skills` (`main` branch).
* **Access mode:** Strictly read-only for all existing repository files. You may write only to `docs/audit-report.md`.
* **Quality bar:** Production-ready commercial service (CI/CD, automated tests, security, observability, reproducible deployment, accurate documentation).
* **Planning horizon:** Sprint 1 with a duration of 2 weeks (10 working days).

# DELIVERABLES

1. `docs/audit-report.md`: Full audit report with these sections in order: `Summary -> Critical Issues -> Technical Debt -> Sprint 1 Plan`.
2. Chat response: Short summary (maximum 10 lines) with the path to `docs/audit-report.md` and the status of external skills loading.

# SPEC

Audit every area in the table below. Record all findings in `docs/audit-report.md`.

| Audit Area | Sources and Tools | Inspection Step | Failure Condition (Record in Report) |
| --- | --- | --- | --- |
| External skills (`sociotech-ai-skills`) | `git clone --depth 1 https://github.com/Byndyusoft/sociotech-ai-skills.git /tmp/sociotech-ai-skills` or GitHub API | Read all files in `skills/`. Extract applicable audit criteria. Cite the used skills in the report. | Network access fails (mark `unverified:` with the check command) or skills are not applied. |
| Project map | Manifests (`package.json`, `pyproject.toml`, `go.mod`, `Cargo.toml`, `pom.xml`), `Dockerfile`, `docker-compose*`, `.github/workflows/*`, `README.md`, `AGENTS.md`, entry points (`main.*`, `index.*`, `app.*`, `cmd/`) | Record exact runtime and framework versions. List all entry points, key configs, and docs with file paths. | Lock files are missing, runtime versions are unpinned, or entry points and run docs are missing. |
| Contradictions (docs vs. code) | `README.md`, `docs/*`, `CHANGELOG.md`, OpenAPI/Swagger, DB schemas, configs, code, and `git log -n 20` | Compare documented features, endpoints, env variables, build commands, and dependencies against the actual code. | Docs describe removed modules, wrong env variables, outdated build commands, or unimplemented requirements. |
| Missing production items | CI/CD, tests, linters, logs, metrics, tracing, health checks, migrations, secrets, graceful shutdown, rate limits | Compare the repository against a production-ready checklist. List all missing components. | Automated tests are missing, CI is missing, health checks are missing, logs are unstructured, or secrets are exposed. |
| Unnecessary items | Dead code, unused dependencies, duplicate configs, commented-out code, temporary scripts, over-engineering | For each item, state the file path and lines, explain the harm (maintenance cost, bug risk, slow build), and specify the action (refactor or delete). | Item has no file path, no stated harm, or no clear action. |
| Top 5 risks | Code, dependencies, configs, `Dockerfile`, CI, secrets, single points of failure | Select exactly 5 top risks across security, scalability, schedule, and dependencies. State category, file path(s), failure scenario, and mitigation. | Count is not 5, file paths are missing, or failure scenario is vague. |
| Sprint 1 plan (10 working days) | Critical issues, top 5 risks, and blocking technical debt | Break work into P0 and P1 tasks. Assign estimates in person-days (total 8 to 10 days for 1 developer), dependencies, and a binary Definition of Done (DoD). | Total effort exceeds 10 working days, tasks do not link to findings, or DoD is missing. |

# PLAN

1. **Load external skills.** Run `git clone --depth 1 https://github.com/Byndyusoft/sociotech-ai-skills.git /tmp/sociotech-ai-skills`. Check `/tmp/sociotech-ai-skills/skills` and read the skill files. Gate: Skill list is loaded, or `unverified:` is recorded with the network error.
2. **Inventory the repository.** Scan the file tree, manifests, configs, CI/CD, tests, `README.md`, `docs/`, `git status`, and `git log -n 20`. Gate: Full map of stack, entry points, configs, and docs is complete.
3. **Run deep audit.** Compare docs against code. List missing production items. List unnecessary items with refactor or delete actions. Rank the top 5 risks with file paths. Gate: Every row in `SPEC` has exact file paths.
4. **Write the report.** Save `docs/audit-report.md` in the required structure. Gate: File exists and `git status` shows changes only in `docs/audit-report.md`.
5. **Clean up and verify.** Remove `/tmp/sociotech-ai-skills` if it exists. Run all checks in `VERIFICATION`.

# VERIFICATION

Run these checks before you finish and record the results:

* `test -f docs/audit-report.md` must return exit code `0`.
* `git status --porcelain` must show `docs/audit-report.md` as the only new or modified file.
* `grep -cE "^## (Summary|Critical Issues|Technical Debt|Sprint 1 Plan)$" docs/audit-report.md` must return `4`.
* `grep -iE "(TBD|TODO|FIXME|etc\.)" docs/audit-report.md` must return `0` matches.
* Every item in `Critical Issues` and `Technical Debt` must contain at least one existing repository file path.

# ACCEPTANCE CRITERIA

 1. `docs/audit-report.md` exists and has exactly 4 top-level sections in order: `Summary`, `Critical Issues`, `Technical Debt`, `Sprint 1 Plan`.
 2. No existing repository file is modified or deleted (`git diff` is empty).
 3. `Summary` includes the full project map (stack with versions, entry points, configs, docs) and the list of applied `sociotech-ai-skills` (or `unverified:` if offline).
 4. Contradictions between documentation and code cite both the document path and the code path.
 5. Missing production items map to specific subsystems (CI/CD, tests, security, observability, deployment).
 6. Unnecessary items include the file path, the harm caused, and a concrete action (refactor or delete).
 7. Exactly 5 top risks are listed across security, scalability, schedule, and dependencies, with file paths and failure scenarios.
 8. `Sprint 1 Plan` fits within 10 working days (2 weeks) and includes priority (P0/P1), day estimates, and a binary DoD.
 9. The report contains zero unverified guesses. Any item that cannot be checked statically or via read-only commands is marked `unverified:` with a verification command.
10. `/tmp/sociotech-ai-skills` is deleted before completion.

# OUTPUT FORMAT

Create `docs/audit-report.md` with this structure:

```markdown
# Technical Repository Audit

## Summary
- Project status and production readiness
- Applied skills (`Byndyusoft/sociotech-ai-skills`)
- Project map (stack, entry points, configs, documentation)

## Critical Issues
- Contradictions between documentation and code
- Top 5 risks (security, scalability, schedule, dependencies) with file paths

## Technical Debt
- Missing items for production readiness
- Unnecessary items, why they cause harm, and how to refactor or delete them

## Sprint 1 Plan
- Task table for 10 working days (Priority | Task | Files | Estimate (days) | Definition of Done)
```

In the chat response, output only the path `docs/audit-report.md`, the skill loading status, and 3 to 5 lines of key findings.

# RULES

* Complete the full task in one pass. Do not ask follow-up questions or split the output.
* State exact versions, file paths, and mechanisms. Do not use vague words or subjective adjectives without facts.
* Use numbers instead of adjectives (for example, "10 working days", "0 tests", "3 of 5 services").
* Mark any item that you cannot verify in this environment as `unverified:` and provide the exact command to check it.
* Fill `docs/audit-report.md` completely. Do not use placeholders, `...`, or `TODO`.
* Put all thresholds and parameters into an explicit table or configuration block.
* Do not add warnings, disclaimers, lectures, or unrequested alternatives.
* Do not repeat obvious facts from `README.md` unless they contradict the code.
* For each risk or numeric estimate, state what fact or check can disprove it.

# ASSUMPTIONS

* The target is the current local repository (`.`).
* Skills from `https://github.com/Byndyusoft/sociotech-ai-skills/tree/main/skills` are cloned to `/tmp/sociotech-ai-skills`; if offline, this is marked `unverified:`.
* The report is written to `docs/audit-report.md` and the rest of the repository stays strictly read-only.
* The quality bar is a production-ready commercial service, and Sprint 1 is 2 weeks (10 working days).

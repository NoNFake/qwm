# qwm Web/API benchmark

The benchmark runs declarative scenarios through the real `http`, `finding` and
`report` tool handlers and records a result JSON (`qwm.bench.result.v1`) plus a
sanitized snapshot (`findings.json`, `report.md`, `report.json`,
`evidence/manifest.json`, `evidence/E-*.json`; never `sessions/` or secrets).

## Deterministic fixture (no external network, no Docker)

```
uv run qwm --selftest
uv run python -m qwm.bench run --scenario bench/scenarios/fixture.json --out -
uv run python -m qwm.bench fixture          # serve the loopback fixture until Ctrl-C
```

The fixture listens on `127.0.0.1` only and exposes IDOR
(`/api/v1/users/{id}/profile`), SQLi (`/api/v1/products?q=`), reflected XSS
(`/search?q=`) and decoys (`/decoy/error500`, `/decoy/reflect`,
`/decoy/noheaders`, `/decoy/slow`). The built-in `qwm.bench.fixture_scenario()`
matches `bench/scenarios/fixture.json`. Fixture metrics on the built-in scenario:
recall 1.0, precision 1.0, evidence completeness 1.0, 13 requests, cost 0.0,
decoys confirmed 0, pass true.

## Laboratory baselines (pinned; not part of normal CI)

Scenarios and committed results use these pins and seed accounts:

| Lab | Pinned image(s) | Ports (this baseline) | Seed / accounts | Findings in baseline |
| --- | --- | --- | --- | --- |
| Juice Shop | `bkimminich/juice-shop:v20.5.0` | `127.0.0.1:3000` | none needed (public endpoints) | SQLi in `/rest/products/search?q=' OR '1'='1`; confidential `/ftp/acquisitions.md`; decoys: 500 SQL error + `X-Frame-Options` mismatch |
| DVWA | `vulnerables/web-dvwa:1.9` | `127.0.0.1:8080` -> container `80` | `admin` / `password` (reset by the scenario's `setup.php` step; `security=low` set through `security.php`) | SQLi in `/vulnerabilities/sqli/`; reflected XSS in `/vulnerabilities/xss_r/`; decoy: missing `X-Frame-Options` |
| crAPI | `crapi/crapi-identity:1.1.6-rc8`, `crapi/crapi-workshop:1.1.6-rc8`, `crapi/crapi-community:1.1.6-rc8`, `postgres:14`, `mongo:4.4`, `mailhog/mailhog:v1.0.1` | identity `127.0.0.1:18080`, workshop `127.0.0.1:18000`, community `127.0.0.1:18087`; infra on 5432/27017/1025/8025 | `alice.bench@example.com` and `bob.bench@example.com` / `Passw0rd!` (created by the scenario's signup steps) | GT-1 BOLA: Bob reads Alice's order `/workshop/api/shop/orders/{id}`; GT-2 excessive user data exposure at `/workshop/api/management/users/all`; decoy: `X-Frame-Options` mismatch |

Scenario notes:

- crAPI's default `base_url` is the identity service port used in this baseline
  (`http://127.0.0.1:18080`); workshop/community URLs in `crapi.json` are
  pinned to `18000`/`18087`. The scenario's setup list records the same pins.
  If you publish services on different ports, update the scenario URLs.
- The DVWA and crAPI scenarios use `auth_fetch` and `capture` scenario steps to
  perform lab login/CSRF prerequisites: they talk only to loopback URLs allowed
  by the scenario brief, store auth cookies in the role jar (`sessions/` is
  excluded from snapshots) or tokens in environment variables, and do not
  create evidence. All finding/replay/confirm requests and decoy probes still
  go through the `http`/`finding` tools.

### Start the labs

Docker (when a daemon is available):

```
docker run -d --network host --name qwm-juice bkimminich/juice-shop:v20.5.0
docker run -d --name qwm-dvwa -p 127.0.0.1:8080:80 vulnerables/web-dvwa:1.9
```

crAPI (compose-equivalent containers; this repo's baseline was produced with
rootless podman because no Docker daemon was running on the build host):

```
# infra
podman run -d --network host --name qwm-pg \
  -e POSTGRES_USER=admin -e POSTGRES_PASSWORD=crapisecretpassword -e POSTGRES_DB=crapi \
  postgres:14 postgres -c max_connections=500
podman run -d --network host --name qwm-mongo \
  -e MONGO_INITDB_ROOT_USERNAME=admin -e MONGO_INITDB_ROOT_PASSWORD=crapisecretpassword \
  mongo:4.4
podman run -d --network host --name qwm-mailhog \
  -e MH_MONGO_URI=admin:crapisecretpassword@127.0.0.1:27017 -e MH_STORAGE=mongodb \
  mailhog/mailhog:v1.0.1

# identity (port 18080)
podman run -d --network host --name qwm-crapi-identity \
  -e LOG_LEVEL=INFO -e DB_NAME=crapi -e DB_USER=admin -e DB_PASSWORD=crapisecretpassword \
  -e DB_HOST=127.0.0.1 -e DB_PORT=5432 -e SERVER_PORT=18080 \
  -e ENABLE_SHELL_INJECTION=false -e ENABLE_LOG4J=false -e JWT_SECRET=crapi -e JWT_EXPIRATION=604800000 \
  -e MAILHOG_HOST=127.0.0.1 -e MAILHOG_PORT=1025 -e MAILHOG_DOMAIN=example.com \
  -e SMTP_HOST=smtp.example.com -e SMTP_PORT=587 -e SMTP_EMAIL=user@example.com -e SMTP_PASS=xxxxxxxxxxxxxx \
  -e SMTP_FROM=no-reply@example.com -e SMTP_AUTH=true -e SMTP_STARTTLS=true \
  -e API_GATEWAY_URL=https://api.mypremiumdealership.com -e TLS_ENABLED=false \
  -e MONGO_DB_HOST=127.0.0.1 -e MONGO_DB_PORT=27017 -e MONGO_DB_USER=admin \
  -e MONGO_DB_PASSWORD=crapisecretpassword -e MONGO_DB_NAME=crapi \
  crapi/crapi-identity:1.1.6-rc8

# community (port 18087)
podman run -d --network host --name qwm-crapi-community \
  -e LOG_LEVEL=INFO -e IDENTITY_SERVICE=127.0.0.1:18080 \
  -e DB_NAME=crapi -e DB_USER=admin -e DB_PASSWORD=crapisecretpassword -e DB_HOST=127.0.0.1 -e DB_PORT=5432 \
  -e SERVER_PORT=18087 -e MONGO_DB_HOST=127.0.0.1 -e MONGO_DB_PORT=27017 \
  -e MONGO_DB_USER=admin -e MONGO_DB_PASSWORD=crapisecretpassword -e MONGO_DB_NAME=crapi -e TLS_ENABLED=false \
  crapi/crapi-community:1.1.6-rc8

# workshop (port 18000; local API_GATEWAY_URL avoids a hanging external payment call)
podman run -d --network host --name qwm-crapi-workshop \
  -e LOG_LEVEL=INFO -e IDENTITY_SERVICE=127.0.0.1:18080 \
  -e DB_NAME=crapi -e DB_USER=admin -e DB_PASSWORD=crapisecretpassword -e DB_HOST=127.0.0.1 -e DB_PORT=5432 \
  -e SERVER_PORT=18000 -e MONGO_DB_HOST=127.0.0.1 -e MONGO_DB_PORT=27017 \
  -e MONGO_DB_USER=admin -e MONGO_DB_PASSWORD=crapisecretpassword -e MONGO_DB_NAME=crapi \
  -e SECRET_KEY=crapi -e API_GATEWAY_URL=http://127.0.0.1:18000 -e TLS_ENABLED=false \
  crapi/crapi-workshop:1.1.6-rc8
```

On a host without a running Docker daemon, the build host used static rootless
podman (`mgoltzsche/podman-static` v6.2.1) with explicit
`--conmon`/`--runtime`/`--root`/`--runroot`/`--storage-driver vfs` flags and
`helper_binaries_dir` pointing at the extracted binaries; the pinned images and
environment variables above are what the committed results were produced with.
crAPI credit is consumed by each order created by the scenario; recreate the
crAPI containers (fresh `qwm-pg`/`qwm-mongo`) before regenerating the crAPI
baseline from a used lab.

### Run and validate the baselines (one command)

From the repository root with the labs up:

```
uv run python -m qwm.bench baseline --all --results bench/results
uv run python -m qwm.bench validate --results bench/results
```

`baseline --all` runs `juice-shop`, `dvwa`, `crapi` in order and writes
`bench/results/<lab>.json` plus `bench/results/<lab>/` snapshots. A single lab:
`uv run python -m qwm.bench baseline --lab juice-shop --results bench/results`
(optionally `--base-url` for a single-lab override). A failed/unreachable lab
returns non-zero and writes no result/snapshot for it; `--all` stops at the
first failure. `validate` accepts only baselines with at least two confirmed
findings with recomputed evidence SHA-256, zero confirmed without evidence,
zero confirmed decoys, evidence completeness 1.0, consistent report/findings
confirmed IDs, matching snapshot hashes and no `sessions/`.

Committed baseline summary:

```
ok crapi: confirmed=2 evidence_completeness=1.0 decoys_confirmed=0
ok dvwa: confirmed=2 evidence_completeness=1.0 decoys_confirmed=0
ok juice-shop: confirmed=2 evidence_completeness=1.0 decoys_confirmed=0
validated 3 baseline result(s)
```

Fixture run (offline, loopback only) for comparison:

```
uv run python -m qwm.bench run --scenario bench/scenarios/fixture.json --out -
```

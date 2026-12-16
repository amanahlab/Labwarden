# HTTP API Reference

LabWarden exposes a JSON REST API under `/api/v1` plus `/healthz` and `/metrics` at the root.

## Authentication & authorization

| Credential | Header / mechanism | Access scope |
|---|---|---|
| **Admin session** | Session cookie from `POST /api/v1/auth/login` | Full read and write access to all dashboard endpoints, settings, logs, and raw SBOM export |
| **Read-only API token (`vxr_…`)** | `Authorization: Bearer vxr_…` | Affirmative allowlist of 21 read-only `GET /api/v1/*` endpoints (below) plus `GET /metrics` when `LABWARDEN_METRICS=bearer`. Cannot mutate state or read secrets, logs, system status, or raw SBOMs (`401`). |
| **Enrollment token (`vxe_…`)** | `Authorization: Bearer vxe_…` | `POST /api/v1/ingest/enroll` only |
| **Host credential (`vxa_…`)** | `Authorization: Bearer vxa_…` | `/api/v1/ingest/{run,sbom,event}` for its own bound host only (`403` for any other host) |

Create and revoke `vxr_` tokens in **Settings → Read-only API tokens**. Tokens are stored as SHA-256 hashes and shown once at creation.

### Rate limiting & errors

- Repeated bad tokens from one IP trigger `429 Too Many Requests` with a `Retry-After` header. Valid `vxr_` tokens and valid `vxa_` host credentials continue to pass behind shared NAT while bad tokens from that IP are throttled.
- All JSON error responses use the shape:

```json
{ "error": "human-readable message" }
```

### Common pagination & sorting parameters

List endpoints accept:

| Parameter | Default | Description |
|---|---|---|
| `page` | `1` | 1-based page number |
| `size` | `25` | Page size |
| `sort` | *(endpoint default)* | Whitelisted sort column |
| `order` | *(endpoint default)* | `asc` or `desc` |

### Shared finding filter parameters

The vulnerability, finding, and CSV export endpoints accept these query parameters:

`q`, `severity` (comma-separated or repeated), `fix`, `host_id`, `target_id`, `vuln_id`, `location`, `group`, `pkg_type`, `pkg_name`, `pkg_version`, `new_days` (`0`–`365`), `kev` (`true`), `status`.

---

## Health endpoint (unauthenticated)

| Method | Path | Response |
|---|---|---|
| `GET` | `/healthz` | `200 {"status":"ok"}` when SQLite is reachable; `503 {"error":"database unavailable"}` otherwise. Intentionally omits version info. |

---

## Read-only dashboard endpoints

Accessible with either an **admin session** or a **read-only API token (`Authorization: Bearer vxr_…`)**.

### Overview & trends

| Method | Path | Query parameters | Description |
|---|---|---|---|
| `GET` | `/api/v1/summary` | — | Fleet-wide severity counts, KEV count, fixable count, host/target totals, and EOL summary |
| `GET` | `/api/v1/trends` | `days` (default `30`) | Daily historical exposure trend |
| `GET` | `/api/v1/eol` | — | VMs and live scan targets at `eol` or `approaching` (within 90 days), plus dataset `fetched_at`, `refresh_enabled`, and `cycles` |
| `GET` | `/api/v1/groups` | — | Distinct host groups with summary counts |

### Vulnerabilities, findings & triage

| Method | Path | Query parameters | Description |
|---|---|---|---|
| `GET` | `/api/v1/vulnerabilities` | Finding filters + pagination | Aggregated vulnerabilities (one row per CVE/GHSA) |
| `GET` | `/api/v1/vulnerabilities/{id}` | — | Vulnerability metadata (`CVSS`, `EPSS`, references, CWEs), up to 500 affected instances, and matching triage rules |
| `GET` | `/api/v1/vulnerabilities/export.csv` | Finding filters | Streams matching findings as `text/csv` (`labwarden-findings.csv`) with spreadsheet formula neutralization |
| `GET` | `/api/v1/findings` | Finding filters + pagination | Individual finding instances (package on target) |
| `GET` | `/api/v1/findings/by-package` | Finding filters + pagination | Findings grouped by remediation package and fixed version |
| `GET` | `/api/v1/findings/by-host` | Finding filters + pagination | Findings aggregated per host |
| `GET` | `/api/v1/findings/by-location` | Finding filters + pagination | Findings grouped by package installation path on a target |
| `GET` | `/api/v1/triage` | `q`, `status`, `scope`, `expired` (`true`\|`false`\|`soon`), `group`, `host_id`, `vuln_id` + pagination | Active and expired triage rules |

### Package inventory

| Method | Path | Query parameters | Description |
|---|---|---|---|
| `GET` | `/api/v1/packages` | `q`, `name`, `version`, `pkg_type`, `group`, `host_id`, `target_id`, `vulnerable` (`true`) + pagination | Installed packages across live hosts (including zero-CVE packages) plus `index_status` |
| `GET` | `/api/v1/packages/ecosystems` | — | Available `pkg_type` values in the inventory |

### Hosts, images & scans

| Method | Path | Query parameters | Description |
|---|---|---|---|
| `GET` | `/api/v1/hosts` | `q`, `group`, `kind`, `status`, `eol` (`eol`\|`approaching`\|`any`) + pagination | Enrolled hosts and health status (`400` on invalid `eol`) |
| `GET` | `/api/v1/hosts/{id}` | — | Host details and its targets |
| `GET` | `/api/v1/images` | `q`, `host` (host ID), `registry`, `status` (`local`\|`pinned`\|`unchecked`\|`current`\|`outdated`\|`not_found`\|`error`), `vulnerable` (`true`), `kev` (`true`), `severity` + pagination | Running container images across hosts with upstream update status |
| `GET` | `/api/v1/images/registries` | — | Registries observed across running images |
| `GET` | `/api/v1/images/hosts` | — | Hosts reporting running container images |
| `GET` | `/api/v1/scans` | `host_id`, `target_id`, `q`, `source` + pagination | Received scan history |
| `GET` | `/api/v1/scans/{id}/diff` | — | New and fixed findings introduced by a specific scan |

### Example: query critical KEV findings with a read-only token

```bash
curl -fsS \
  -H "Authorization: Bearer vxr_your_token_here" \
  "https://labwarden.example.lan/api/v1/vulnerabilities?kev=true&severity=Critical,High&size=50"
```

### Example: find every host running a specific package

```bash
curl -fsS \
  -H "Authorization: Bearer vxr_your_token_here" \
  "https://labwarden.example.lan/api/v1/packages?name=openssl&pkg_type=deb"
```

---

## Admin session endpoints (summary)

All mutating operations and sensitive reads require an authenticated admin session cookie (and pass cross-origin CSRF protection):

- **Auth:** `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`, `POST /api/v1/auth/logout-all`
- **Triage:** `PUT /api/v1/vulnerabilities/{id}/triage`, `POST /api/v1/triage` (bulk), `DELETE /api/v1/triage/{id}`
- **Hosts & SBOMs:** `PATCH /api/v1/hosts/{id}`, `DELETE /api/v1/hosts/{id}`, `DELETE /api/v1/hosts/{id}/credential`, `GET /api/v1/targets/{id}/sbom`
- **Tokens & credentials:** `GET|POST /api/v1/tokens`, `DELETE /api/v1/tokens/{id}`, `GET /api/v1/agent-credentials`, `GET|POST /api/v1/api-tokens`, `DELETE /api/v1/api-tokens/{id}`
- **Central scans:** `GET|POST /api/v1/central-targets`, `PATCH|DELETE /api/v1/central-targets/{id}`, `POST /api/v1/central-targets/{id}/scan`
- **Operations & logs:** `GET /api/v1/events`, `GET /api/v1/system`, `POST /api/v1/images/check`, `POST /api/v1/db/update`, `POST /api/v1/rematch`, `POST /api/v1/notify/test`

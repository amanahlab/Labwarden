# Agent Ingest Protocol

Agents communicate with the server exclusively through `/api/v1/ingest/*`. The protocol is strictly push-only: the server never initiates connections to agents.

## Lifecycle of a scan run

```text
0. First run only:  POST /api/v1/ingest/enroll  (Bearer vxe_… enrollment token)
                      └─ returns per-host credential (vxa_…)
1. Start run:       POST /api/v1/ingest/run     { status: "started", ... }
2. For each target: POST /api/v1/ingest/sbom    (gzipped Syft JSON)
3. On warnings:     POST /api/v1/ingest/event   { host, level, message, run_id }
4. Finish run:      POST /api/v1/ingest/run     { status: "ok"|"error", targets, images }
```

Steps 1–4 authenticate with `Authorization: Bearer <vxa_credential>`. Every credential is bound to a single host name — naming a different host returns `403 Forbidden` and logs a warning.

---

## `POST /api/v1/ingest/enroll`

Exchanges a valid enrollment token (`vxe_…`) for a per-host credential (`vxa_…`).

- **Auth:** `Authorization: Bearer <enrollment-token>`
- **Body:** `{ "host": "<hostname>" }` (`host` must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
- **Responses:**
  - `201 Created` — returns `{"host": "<hostname>", "credential": "vxa_…"}`, which the agent stores in `/var/lib/labwarden/credential` (mode `0600`).
  - `401 Unauthorized` — missing, invalid, revoked, expired, or exhausted enrollment token.
  - `409 Conflict` — that host name already holds an active credential. Reset it on the host's page before re-enrolling.
  - `429 Too Many Requests` — client IP is temporarily locked out after repeated bad enrollment attempts.

If an enrolled agent later receives `401` on a credentialed ingest call (for example, after an admin clicked **Reset credential**), it attempts to re-enroll once using its configured token.

---

## `POST /api/v1/ingest/run`

Records the start or completion of a scan run.

- **Auth:** `Authorization: Bearer <host-credential>`
- **Body (`application/json`):**

| Field | Type | Required | Description |
|---|---|---|---|
| `host` | `string` | Yes | Must match the credential's bound host |
| `kind` | `string` | No | `vm` (default), `docker`, or `host` |
| `group` | `string` | No | Host group (max 64 chars) |
| `os`, `arch`, `ip` | `string` | No | Host facts reported by the agent |
| `agent_version` | `string` | No | Agent release version (used to flag outdated agents) |
| `interval` | `int` | No | Configured scan interval in seconds (`0`–`2592000`) |
| `run_id` | `string` | No | Identifier correlating run, SBOMs, and events |
| `status` | `string` | Yes | `started`, `ok`, or `error` |
| `message` | `string` | No | Optional human-readable summary |
| `targets` | `string[]` | On `ok` | Complete list of scanned target names. On `status="ok"`, targets absent from this list are **retired** (`[]` retires all; omitted/`null` retires none; ignored on `error`). |
| `images` | `object[]` | Docker only | Complete list of running containers on this host (max `1000` entries; more returns `400`). Each entry has `{ container, ref, image_id, repo_digests, created }`. Replaces the host's stored container list and queues upstream image checks. Invalid individual entries are dropped with a warning event. |

- **Response:** `202 Accepted` (`{"ok": true}` on `started`; `{"ok": true, "retired": <count>}` on `ok`/`error`).

---

## `POST /api/v1/ingest/sbom`

Uploads a Syft JSON SBOM for one scan target and queues asynchronous Grype matching and package indexing.

- **Auth:** `Authorization: Bearer <host-credential>`
- **Headers:** `Content-Encoding: gzip` (recommended; plain JSON also accepted)
- **Query parameters:** `host` (required), `target`, `kind`, `group`, `os`, `arch`, `ip`, `agent_version`, `interval`, `run_id`, `duration_ms`
- **Size limits:** Compressed body capped at `LABWARDEN_MAX_REPORT_MB` (default `256` MiB); decompressed gzip stream capped at `4 × LABWARDEN_MAX_REPORT_MB` to defeat gzip bombs.
- **Idempotency:** Retrying the same `(host, target, run_id)` is deduplicated and not matched twice.
- **Responses:**
  - `202 Accepted` — `{"queued": true, "job_id": <id>}`
  - `413 Payload Too Large` — upload or decompressed stream exceeds configured limit
  - `503 Service Unavailable` — job queue reached `LABWARDEN_QUEUE_MAX` or less than 1 GB of disk is free. The agent spools the SBOM locally (up to 20 files in `/var/lib/labwarden/spool`) and retries on the next run.

---

## `POST /api/v1/ingest/event`

Submits an agent warning or error to the dashboard's **Logs** view.

- **Auth:** `Authorization: Bearer <host-credential>`
- **Body (`application/json`):** `{ "host": "...", "level": "info|warn|error", "message": "...", "run_id": "..." }`
- **Response:** `202 Accepted` (`{"ok": true}`)

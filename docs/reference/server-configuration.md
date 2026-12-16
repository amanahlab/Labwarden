# Server Configuration

All server settings are optional environment variables. Put them in a private `.env` file (`chmod 600 .env`) next to `docker-compose.yml` and apply changes with `docker compose up -d`. See [`.env.example`](https://github.com/coronas2k/labwarden/blob/main/.env.example) for a ready-to-copy template.

## Authentication & sessions

| Variable | Default | Description |
|---|---|---|
| `LABWARDEN_ADMIN_PASSWORD` | *(generated)* | Admin password for the web UI, at least 12 characters (any password containing `change-me` or `changeme`, case-insensitive, is rejected). If unset, LabWarden generates a random password on first start and writes it to `$LABWARDEN_DATA/admin-password` (mode `0600`, never logged). Setting this variable deletes the generated file. Changing it signs out all sessions. |
| `LABWARDEN_AUTH_DISABLED` | `false` | `true` disables password auth (use only on a trusted private network; logs a warning every hour). Cannot be combined with `LABWARDEN_ADMIN_PASSWORD`. |
| `LABWARDEN_INGEST_TOKEN` | *(unset)* | Optional bootstrap enrollment token (at least 16 characters, never expires). Imported once on startup; revoking it in **Settings** persists across restarts. Short-lived tokens created in the UI are safer. |
| `LABWARDEN_COOKIE_SECURE` | `false` | `true` marks the session cookie `Secure` with the `__Host-` prefix. Enabled automatically for direct TLS, trusted proxy `X-Forwarded-Proto: https`, or matching an `https://` `LABWARDEN_PUBLIC_URL`. Leave off when opening the UI over plain HTTP. |

## Networking, TLS & reverse proxies

| Variable | Default | Description |
|---|---|---|
| `LABWARDEN_PORT` | `8080` | Compose host port binding (`8080` or `127.0.0.1:8080` behind a reverse proxy). |
| `LABWARDEN_ADDR` | `:8080` | Server listen address (`host:port`, e.g. `127.0.0.1:9000`, `[::1]:8080`). The container health check probes this same port on `127.0.0.1` when the host is empty, `0.0.0.0`, or `::`. |
| `LABWARDEN_PUBLIC_URL` | *(unset)* | External URL used to reach the dashboard (e.g. `https://labwarden.example.lan`). Used for links in alert messages and to allow cross-origin checks when a reverse proxy rewrites the `Host` header. |
| `LABWARDEN_TRUSTED_PROXIES` | *(unset)* | Comma-separated IP addresses or CIDRs of reverse proxies allowed to supply `X-Forwarded-For` and `X-Forwarded-Proto` (e.g. `172.30.0.10`). List only the proxy's fixed address, never a whole Docker bridge subnet. |
| `LABWARDEN_TLS_CERT`, `LABWARDEN_TLS_KEY` | *(unset)* | Paths to a PEM certificate chain and private key inside the container to serve HTTPS directly (TLS 1.2+). Renewed files reload within one minute or immediately on `SIGHUP`. Set both or neither. |

## Storage, queue & scanning

| Variable | Default | Description |
|---|---|---|
| `LABWARDEN_DATA` | `./data` (`/data` in Docker) | Directory for SQLite databases (`labwarden.db`, `queue.db`), stored SBOMs, session key, generated admin password, and Grype DB. |
| `LABWARDEN_GRYPE_BIN` | `grype` | Path or binary name for the Grype executable used for vulnerability matching. |
| `LABWARDEN_SYFT_BIN` | `syft` | Path or binary name for the Syft executable used for central registry scans. |
| `LABWARDEN_MAX_REPORT_MB` | `256` | Maximum SBOM upload size in MiB; gzipped uploads may decompress to at most 4× this limit. |
| `LABWARDEN_SCAN_WORKERS` | `2` | Concurrent Grype matching workers (~115 MB RAM each). |
| `LABWARDEN_QUEUE_MAX` | `1000` | Maximum queued scan jobs before new SBOM uploads receive `503` (inventory and maintenance jobs do not count). |
| `LABWARDEN_EVENT_RETENTION` | `50000` | Maximum number of log events retained in SQLite. |
| `LABWARDEN_SCHEDULER` | `true` | Enables scheduled central registry scans configured in **Settings**. |
| `LABWARDEN_DB_UPDATE_AT` | `03:00` | Daily time (`HH:MM`, in `TZ`) to check for a new Grype DB and re-match all stored SBOMs. On startup, only checked if missing or older than 36 hours. |
| `TZ` | `UTC` | Time zone for `LABWARDEN_DB_UPDATE_AT`, `LABWARDEN_NOTIFY_DIGEST_AT`, and the weekly OS EOL refresh (e.g. `Europe/Amsterdam`). |

## Alerts & digests

| Variable | Default | Description |
|---|---|---|
| `LABWARDEN_NOTIFY_URL` | *(unset: off)* | Webhook destination URL. Never logged or shown in the UI. |
| `LABWARDEN_NOTIFY_FORMAT` | `json` | `json` (Slack, Discord, Mattermost, Gotify, generic JSON) or `ntfy` (plain text with `ntfy` headers). |
| `LABWARDEN_NOTIFY_MIN_SEVERITY` | `Critical` | Minimum severity for finding alerts: `Critical`, `High`, `Medium`, or `Low`. |
| `LABWARDEN_NOTIFY_KEV` | `true` | Also alert on CISA KEV findings below `LABWARDEN_NOTIFY_MIN_SEVERITY`. |
| `LABWARDEN_NOTIFY_GROUPS` | *(all)* | Comma-separated host groups allowed to trigger finding alerts. |
| `LABWARDEN_NOTIFY_FIXABLE_ONLY` | `false` | `true` alerts only on findings with a released fix. |
| `LABWARDEN_NOTIFY_WINDOW` | `60s` | Coalescing window before flushing queued finding alerts (Go duration, minimum `30s`). |
| `LABWARDEN_NOTIFY_OP` | `false` | `true` enables state-change operational alerts (stale/failing hosts, outdated vulnerable images, repeated Grype DB update failures). |
| `LABWARDEN_NOTIFY_DIGEST` | `off` | Periodic summary schedule: `off`, `daily`, or `weekly` (Mondays). |
| `LABWARDEN_NOTIFY_DIGEST_AT` | `07:30` | Time of day (`HH:MM`, in `TZ`) to send digests. |

## Image checks, registries, OS EOL & metrics

| Variable | Default | Description |
|---|---|---|
| `LABWARDEN_IMAGE_CHECK` | `true` | `false` stops all upstream registry checks for the **Images** page (air-gapped installs). |
| `LABWARDEN_IMAGE_CHECK_INTERVAL` | `24h` | How often each running image is checked upstream (Go duration, minimum `1h`). |
| `LABWARDEN_IMAGE_REGISTRIES` | *(defaults only)* | Extra registry host names allowed beyond the built-in public list (`docker.io`, `ghcr.io`, `quay.io`, `lscr.io`, `gcr.io`, `registry.k8s.io`, `mcr.microsoft.com`, `public.ecr.aws`). Registries with credentials are allowed automatically. |
| `DOCKER_CONFIG` | *(unset)* | Directory containing a Docker `config.json` with inline `auths` for private registries (used by both image checks and central scans). Never shown or logged. |
| `SYFT_REGISTRY_AUTH_AUTHORITY`, `…_USERNAME`, `…_PASSWORD`, `…_TOKEN` | *(unset)* | Single-registry credentials for central scans and image checks (legacy `GRYPE_REGISTRY_AUTH_*` names also work). |
| `LABWARDEN_EOL_CHECK` | `true` | `false` disables weekly refreshes from `endoflife.date` and evaluates OS support offline using the embedded snapshot and cached dates. |
| `LABWARDEN_METRICS` | `off` | `off` (default) disables `GET /metrics` (returns plain-text `404`); `bearer` enables Prometheus exposition behind `Authorization: Bearer`. Any other value is rejected at startup. |
| `LABWARDEN_METRICS_TOKEN` | *(unset)* | Optional dedicated bearer token for `/metrics` (at least 16 characters, must not start with `vxr_`). Read-only `vxr_` API tokens are also accepted. |

# How LabWarden Works

LabWarden separates **cataloging packages** (on your hosts) from **matching vulnerabilities** (on one central server). That keeps agents lightweight, avoids copying a 3.4 GB vulnerability database to every machine, and lets the server re-evaluate your entire fleet whenever new CVEs are published.

## Architecture

```text
 VM (systemd timer / cron)          Docker host (agent container)        Dashboard container
 ┌──────────────────────┐           ┌──────────────────────────┐        ┌────────────────────────────┐
 │ labwarden-agent.sh   │           │ labwarden-agent.sh (loop)│        │ Go server (chi)            │
 │  syft dir:/   ───────┼── gzip ──▶│  syft docker:<image>  ───┼──────▶ │  /api/v1/ingest/* (cred)   │
 │  spool on failure    │   SBOM    │  via socket proxy        │        │  job queue (River, SQLite) │
 └──────────────────────┘           └──────────────────────────┘        │  grype sbom: + grype DB    │
                                                                        │  SQLite (WAL), SBOM files  │
                                                                        │  React UI (Chakra UI v3)   │
                                                                        └────────────────────────────┘
```

## Components

| Part | Implementation | Responsibility |
|---|---|---|
| **Server** | Go 1.27, `chi`, pure-Go SQLite (`modernc`), single static binary with embedded UI | Serves the web UI and REST API, stores SBOMs and results, runs Grype matching, checks image updates and OS EOL, sends alerts |
| **Web UI** | React 19, Vite, Chakra UI v3, TanStack Query, Recharts | Dashboard for Overview, Inventory, Vulnerabilities, Hosts, Images, Scans, Logs, and Settings |
| **Job queue** | [River](https://riverqueue.com) on a separate SQLite file (`queue.db`) | Processes SBOM matching, package indexing, central registry scans, nightly re-matches, image update checks, OS EOL refreshes, and alert digests |
| **Agent** | POSIX `sh` requiring only `curl`, `gzip`, and pinned Syft (`v1.57.0`) | Runs on Linux VMs or as a Docker container, builds Syft JSON SBOMs, and pushes them over HTTP(S) |
| **Container image** | Alpine Linux, non-root (`uid 10001`), read-only rootfs, health-checked | Bundles the server binary with pinned Grype and Syft binaries |

## Three ways targets enter LabWarden

1. **Linux VM agent:** Runs via a sandboxed `systemd` timer (or cron on non-systemd systems) every 6 hours. Scans `/` by default and, if Docker is present, scans running container images as well.
2. **Docker host agent:** Runs as a hardened container talking to a read-only Docker socket proxy. Scans every running container image on the host and reports running container metadata for the **Images** page.
3. **Central registry scans:** Configured in **Settings → Central scans**. The server pulls `registry:<ref>` metadata directly with Syft on a schedule — no agent needed.

## Nightly re-matching without re-scanning hosts

Because the server keeps the latest gzipped Syft SBOM for every active target:

- Each night at `LABWARDEN_DB_UPDATE_AT` (default `03:00` in `TZ`), the server checks for an updated Grype database, downloads it beside the live copy, and swaps it in atomically.
- Whenever a new database arrives, the server queues a re-match of every stored SBOM. Newly disclosed CVEs appear automatically without waiting for hosts to scan again or consuming host CPU.

## Security model at a glance

- **Agents only push.** The server never opens connections to agents or executes remote commands.
- **Per-host credentials.** Enrollment tokens (`vxe_…`) are single-purpose and short-lived; each enrolled host receives its own credential (`vxa_…`) that can only report for that host.
- **Scoped read access.** Scripts and monitoring tools use read-only API tokens (`vxr_…`) restricted to an affirmative allowlist of `GET` endpoints.

Read the full [Security Architecture](/security-architecture) for trust boundaries, TLS options, container hardening, and supply-chain verification.

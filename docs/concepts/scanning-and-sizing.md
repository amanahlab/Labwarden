# Scanning, Scheduling & Sizing

LabWarden splits cataloging (Syft) from matching (Grype) so vulnerability scanning fits comfortably inside homelab hardware budgets.

## How scans are scheduled

| Source | Mechanism |
|---|---|
| **Linux VMs** | `install.sh` sets up a **systemd timer** (`OnCalendar` every 6 hours, `RandomizedDelaySec=15m`, `Persistent=true` so missed runs catch up after reboot). Without systemd (Alpine, containers), it writes `/etc/cron.d/labwarden-agent` at a random minute. A private lock in `/var/lib/labwarden` prevents overlapping runs. |
| **Docker hosts** | The `labwarden-agent` container runs a scan, sleeps `LABWARDEN_INTERVAL` seconds (default `21600`), and repeats. It lists running containers via the read-only Docker socket proxy and catalogs each distinct image. If a tag moved due to a rebuild, it scans the exact image ID currently running; if that image was already deleted, it falls back to the container filesystem. `LABWARDEN_DOCKER_LABEL` restricts scanning to labeled containers. |
| **Central registry scans** | Added under **Settings → Central scans**. Every configured interval, the server catalogs `registry:<ref>` with Syft, stores the SBOM, and queues Grype matching — no agent needed. |
| **Nightly Grype DB update** | At `LABWARDEN_DB_UPDATE_AT` (default `03:00` in `TZ`), the server checks for a new Grype DB (~3.4 GB), downloads it beside the live copy, and swaps it in atomically so scans never wait. A new DB queues a re-match of every stored SBOM. On startup, the DB is only checked if missing or older than 36 hours. |

## Server sizing

Measured on a 6-CPU, 8 GB RAM host:

- **Queue overhead:** River (on `queue.db`) picks up a queued job in ~100 ms (p99) and processes ~300 jobs/s — Grype CPU/IO is always the bottleneck, not SQLite.
- **Per-match time:** 1–2.5 s per SBOM once the Grype DB is warm in page cache, using ~115 MB of RAM per concurrent Grype worker (`LABWARDEN_SCAN_WORKERS`, default `2`).
- **Cold-cache matches:** The first matches after a server restart or fresh DB download take longer (up to ~25 s for a full VM SBOM) while the DB warms into OS page cache.
- **Fleet re-match:** With `LABWARDEN_SCAN_WORKERS=2`, re-matching 500 targets after a nightly DB update completes in ~10 minutes.
- **Recommended minimum:** 2 GB RAM and 10 GB free disk (the server refuses new SBOM uploads with `503` if free disk drops below 1 GB).

## Agent resource cost

An agent run is a short burst followed by idle sleep. Measured on 6 CPUs with pinned Syft `1.57` and agent defaults (file hashing disabled, `GOGC=50`):

| Target | Scan duration | Peak Syft RAM | Temporary disk |
|---|---|---|---|
| `postgres:17` / `python:3.13` image | 5–16 s | 0.2–0.4 GB | ~image size |
| `homeassistant/home-assistant` (3.4 GB) | 26 s | 0.9 GB | ~image size |
| `/` on a busy dev machine (35 GB home dirs) | 3 min | 2.7 GB | none |

### Priority and limits

- Exporting a Docker image costs Docker itself roughly half as much CPU again during the scan.
- Memory scales with the number of files cataloged, so hard container memory limits often cause OOM failures on large targets.
- Instead of hard memory caps, LabWarden lowers scheduling priority:
  - **systemd:** `Nice=10`, idle I/O scheduling class, `CPUWeight=20`
  - **cron:** `nice`
  - **Docker agent snippets:** `cpu_shares: 256` (adding `cpus: "1"` caps CPU strictly at roughly 2× scan duration)

You can reproduce these benchmarks on your own hardware using `scripts/agent-bench.sh`.

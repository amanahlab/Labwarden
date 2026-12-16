# Agent Configuration

Agents accept configuration through environment variables:

- **Linux host agent:** Passed on the `install.sh` command line and persisted in `/etc/labwarden/agent.env` (owned by `root`, mode `0600`). Re-running `install.sh` preserves existing settings; pass an empty value (`VAR=""`) to clear one.
- **Docker host agent:** Set under `environment:` in your agent `compose.yaml` (keep `LABWARDEN_TOKEN` in a private `.env` file and remove it after initial enrollment).

## Environment variables

| Variable | Applies to | Default | Description |
|---|---|---|---|
| `LABWARDEN_URL` | Linux, Docker | *(required)* | Base URL of the LabWarden dashboard (always use `https://` in production; agents do not follow redirects). |
| `LABWARDEN_TOKEN` | Linux, Docker | *(first run)* | Enrollment token (`vxe_…`) used once on first run to obtain a per-host credential (`vxa_…`). Not needed after enrollment. |
| `LABWARDEN_HOST` | Linux, Docker | Hostname (Linux) / Container ID (Docker) | Host name displayed in the dashboard and bound to the host credential. Always set explicitly for Docker agents. |
| `LABWARDEN_GROUP` | Linux, Docker | `default` | Group label in the dashboard (e.g. `homelab`, `prod`, `media`). |
| `LABWARDEN_KIND` | Linux, Docker | `docker` when scanning containers, else `vm` | Host kind reported to the dashboard (`vm` or `docker`). |
| `LABWARDEN_INTERVAL` | Linux, Docker | `21600` (6h) | Expected interval between scans in seconds. The server marks a host **stale** after missing more than 2.5× this interval. Match this to `LABWARDEN_SCHEDULE` / `LABWARDEN_CRON` when customized. |
| `LABWARDEN_CA_FILE` | Linux, Docker | *(unset)* | Path to a PEM CA certificate to trust for an `https://` dashboard with a private CA. On Linux, `install.sh` copies it to `/etc/labwarden/ca.pem`. |
| `LABWARDEN_DOCKER_SOCK` | Linux, Docker | `/var/run/docker.sock` | Path to the local Docker socket (used when `LABWARDEN_DOCKER_URL` is unset). |
| `LABWARDEN_DOCKER_URL` | Linux, Docker | *(unset)* | URL of a read-only Docker socket proxy (e.g. `tcp://docker-proxy:2375` or `tcp://127.0.0.1:2375`) instead of mounting `/var/run/docker.sock` directly. |
| `LABWARDEN_DOCKER_LABEL` | Linux, Docker | *(unset)* | Limit container scanning to containers matching a Docker label filter (e.g. `labwarden.scan=true`). |
| `LABWARDEN_STATE` | Linux, Docker | `/var/lib/labwarden` | Directory where the per-host `credential` file is stored. |
| `LABWARDEN_SPOOL` | Linux, Docker | `$LABWARDEN_STATE/spool` | Directory holding failed SBOM uploads for retry (max 20 entries). |
| `LABWARDEN_SCAN_PATHS` | Linux | `/` | Space-separated filesystem paths to catalog with Syft. Set to `""` to skip filesystem scanning. |
| `LABWARDEN_EXCLUDES` | Linux | `./proc/** ./sys/** ./dev/** ./run/** ./tmp/** ./var/lib/docker/** ./var/lib/containerd/** ./var/lib/labwarden/** ./snap/** ./mnt/** ./media/**` | Space-separated Syft `--exclude` globs for filesystem scans. **Replaces** the default list rather than appending to it — repeat the defaults above if you add custom exclusions. |
| `LABWARDEN_SCAN_DOCKER` | Linux | `auto` | `auto` scans running containers when Docker is present; `true` or `false` forces container scanning on or off. |
| `LABWARDEN_SCHEDULE` | Linux (systemd) | `*-*-* 00/6:00:00` | systemd timer `OnCalendar` expression (plus `RandomizedDelaySec=15m` and `Persistent=true`). |
| `LABWARDEN_CRON` | Linux (cron) | Every 6h at random minute | Cron expression used on systems without systemd. |
| `LABWARDEN_RUN_NOW` | Linux (`install.sh`) | `1` | Set to `0` to install without triggering an immediate first scan. |
| `TZ` | Docker | `UTC` | Time zone for container log timestamps. |

## Paths installed on Linux hosts

| Path | Permissions | Purpose |
|---|---|---|
| `/usr/local/bin/labwarden-agent` | `0755` | POSIX `sh` agent script (verified against SHA-256 embedded in `install.sh`) |
| `/usr/local/bin/syft` | `0755` | Pinned Syft binary (verified against SHA-256 sums pinned in `install.sh`) |
| `/etc/labwarden/agent.env` | `0600` (`root:root`) | Persisted agent environment variables (refused if writable by non-root) |
| `/etc/labwarden/ca.pem` | `0644` | Copied private CA certificate when `LABWARDEN_CA_FILE` was supplied |
| `/var/lib/labwarden/credential` | `0600` (`root:root`) | Per-host credential (`vxa_…`) received from enrollment |
| `/var/lib/labwarden/spool/` | `0700` (`root:root`) | Local retry queue for failed SBOM uploads (max 20 entries) |
| `labwarden-agent.service` & `.timer` | systemd unit | Sandboxed service (read-only rootfs except `/var/lib/labwarden`, private `/tmp` and `/var/tmp`, `NoNewPrivileges`, reduced capabilities) |
| `/etc/cron.d/labwarden-agent` | `0644` | Fallback schedule on non-systemd hosts, logging to `/var/log/labwarden-agent.log` |

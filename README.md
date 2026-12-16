<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/exports/readme/labwarden-horizontal-on-ink.svg">
    <img src="docs/brand/exports/readme/labwarden-horizontal-on-paper.svg" alt="LabWarden" width="320">
  </picture>
</h1>

A homelab vulnerability dashboard. Agents on your VMs and Docker hosts catalog their packages with [Syft](https://github.com/anchore/syft) on a schedule and push the SBOMs to one central server. The server matches them with [Grype](https://github.com/anchore/grype) against the only copy of the vulnerability DB, tracks what is new or fixed, and shows everything in a web UI. When a new DB arrives each night, every stored SBOM is matched again.

<!-- The top 1600 × 1000 px of screenshots/<name>/overview-{light,dark}-1600.png (scripts/screenshots.sh), testbed data. -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.png">
  <img src="docs/images/overview-light.png" alt="The LabWarden Overview page: a status line, four cards with counts, the findings trend and the riskiest hosts" width="100%">
</picture>

- **Overview**: critical/high counts, known exploited (CISA KEV), fix availability, end-of-life OS and target warnings, a 7/30/90-day trend, the riskiest hosts and the top vulnerabilities.
- **Inventory**: find installed packages across live hosts, including packages with no findings. Each name, version and ecosystem shows the hosts, targets and installation paths, with distinct active vulnerability and KEV counts.
- **Vulnerabilities**: one row per CVE/GHSA, per remediation package (grouped by package and fixed version), per package instance, per host or per package location (path on a target), each drilling down to its package instances. Search, sort, filter by severity, KEV, fix state, triage status, group, ecosystem and exact package version, with bulk triage and CSV export.
- **Vulnerability detail**: description, references, CVSS, EPSS, risk, CWEs, affected packages, and triage (acknowledge, ignore, or mark as a false positive, scoped globally or to a group, host or target, with optional expiry).
- **Hosts**: health (healthy, stale, failing), end-of-life OS and target badges, grouped by group or kind, plus per-host findings, targets, scan history and logs. A target with a stored SBOM can be downloaded as the raw Syft JSON (`GET /api/v1/targets/{id}/sbom`, admin session only).
- **Images**: every running Docker container's image across hosts, grouped by repository, tag and digest, with its build date, open vulnerability and KEV counts, and the containers that run it. The server asks each image's registry whether the tag now points at a new build and whether a newer version tag exists (in the same major and beyond), and shows how old the running build is and how long an update has waited. Digest-pinned images and images with no registry digest (local builds on the classic image store) are marked.
- **Scans and Logs**: every report received with per-scan diffs (new and fixed findings), and every agent run, warning and error. Logs have a live tail.
- **Add host**: three steps from any page (kind, enrollment token, install commands), and it notices when the host enrolls.
- **Settings**: enrollment tokens, read-only API tokens (`vxr_…`) for scripts and scrapers, enrolled hosts, agent install snippets, central registry scans and system status.
- **Alerts**: coalesced webhook alerts (Slack, Discord, Mattermost, Gotify, ntfy or anything that takes JSON) for new findings, optional operational alerts (stale/failing hosts, outdated vulnerable images, failing Grype DB updates) and daily or weekly digests.

## Quick start

Everything runs in Docker (Compose v2.24 or newer). Full documentation is published at **[coronas2k.github.io/labwarden](https://coronas2k.github.io/labwarden/)** — including [Quick Start](https://coronas2k.github.io/labwarden/getting-started/quick-start), [Setup Guides](docs/setup/README.md) (HTTPS with Caddy or nginx, Linux and Docker agents, backups), [Configuration Reference](docs/reference/server-configuration.md), [HTTP API](docs/reference/api.md), and [Security Architecture](docs/security-architecture.md).

```bash
mkdir labwarden && cd labwarden
curl -fsSLO https://raw.githubusercontent.com/coronas2k/labwarden/main/docker-compose.yml
docker compose up -d                                     # http://localhost:8080
docker compose exec labwarden cat /data/admin-password   # the generated admin password
```

Settings are optional. They go in a `.env` file next to `docker-compose.yml`; [`.env.example`](.env.example) lists them.

## Architecture

```
 VM (systemd timer / cron)          Docker host (agent container)        Dashboard container
 ┌──────────────────────┐           ┌──────────────────────────┐        ┌────────────────────────────┐
 │ labwarden-agent.sh   │           │ labwarden-agent.sh (loop)│        │ Go server (chi)            │
 │  syft dir:/   ───────┼── gzip ──▶│  syft docker:<image>  ───┼──────▶ │  /api/v1/ingest/* (cred)   │
 │  spool on failure    │   SBOM    │  via /var/run/docker.sock│        │  job queue (River, SQLite) │
 └──────────────────────┘           └──────────────────────────┘        │  grype sbom: + grype DB    │
                                                                        │  SQLite (WAL), SBOM files  │
                                                                        │  React UI (Chakra UI v3)   │
                                                                        └────────────────────────────┘
```

| Part | Tech |
|---|---|
| Server | Go 1.27, chi, modernc SQLite (pure Go, no CGO), single static binary with the UI embedded |
| UI | React 19, Vite, Chakra UI v3, TanStack Query, Recharts |
| Agent | POSIX `sh`, needs only `curl`, `gzip` and `syft` (pinned `v1.57.0`, bumped together with Grype) |
| Image | Alpine with the pinned Grype binary, non-root, health-checked |
| Jobs | [River](https://riverqueue.com) on its own SQLite file (`queue.db`): SBOM matching, package indexing, central scans, re-matches, the daily DB update |

### How scans are scheduled

| Where | Mechanism |
|---|---|
| **VMs** | `install.sh` installs Syft, the agent and a **systemd timer** (`OnCalendar` every 6h, `RandomizedDelaySec=15m`, `Persistent=true` so missed runs catch up). Without systemd (Alpine, containers) it writes `/etc/cron.d/labwarden-agent` at a random minute. A lock in `/var/lib/labwarden` prevents overlapping runs. The installer checks every download: the Syft release tarball against SHA-256 sums pinned in `install.sh`, and the agent script against the SHA-256 the dashboard writes into the `install.sh` it serves. It refuses settings that could break out of its configuration file, cron line or unit. The service runs as root (it must read every file and the Docker socket) inside a systemd sandbox: the system is read-only except `/var/lib/labwarden`, with no privilege gain and a reduced capability set. The agent passes its credential to curl in a header file, never on the command line. |
| **Docker hosts** | The `labwarden-agent` container runs the agent, then sleeps `LABWARDEN_INTERVAL` seconds, in a loop. It lists running containers through the read-only Docker socket and catalogs each distinct image. If a tag was moved by a rebuild, it scans the image actually running. If that image was already deleted, it scans the container filesystem. `LABWARDEN_DOCKER_LABEL` limits scanning to labelled containers. |
| **Registry images** | Added in Settings. Every N minutes the server catalogs `registry:<ref>` with Syft, keeps the SBOM and matches it, with no agent involved. Like agent SBOMs, it is re-matched against each new DB. Private registries: set `SYFT_REGISTRY_AUTH_*` (or the older `GRYPE_REGISTRY_*`, which is passed on) on the server, or mount a Docker `config.json` and set `DOCKER_CONFIG` (see [Private registries](docs/setup/server-docker-compose.md#private-registries)). |
| **Image updates** | The server checks every running image against its registry once a day (`LABWARDEN_IMAGE_CHECK_INTERVAL`), and a new image within minutes of the agent run that reports it. Per repository that is one tag list and one `HEAD` per running tag; Docker Hub does not count `HEAD` requests as pulls. One registry request runs at a time, a rate limit (`429`) stops the check of that repository until the next round, and a restart only checks repositories that are due. **Images → Check now** checks everything at once. |
| **Grype DB** | Only the server has it (about 3.4 GB). It checks for a new one once a day at `LABWARDEN_DB_UPDATE_AT`, downloads it next to the live copy and swaps it in, so there is never a second download and scans never wait. A new DB queues a re-match of every stored SBOM. Settings → System shows the build date, the next update and the last re-match, with **Update DB now** and **Re-match all now** buttons. Agents need no DB and no internet access. |

**Sizing.** Measured on 6 CPUs and 8 GB of RAM: the queue picks a job up within about 100 ms (p99) and handles about 300 jobs a second, so Grype is the limit. Matching an SBOM takes 1–2.5 s once the DB is in memory, with about 115 MB per Grype process. The first matches after a restart or a new DB take longer (up to about 25 s for a full VM) while the DB is read from disk. With `LABWARDEN_SCAN_WORKERS=2`, re-matching 500 targets takes about 10 minutes.

**Agent cost.** A run is a burst, then nothing until the next one. Measured on 6 CPUs with Syft 1.57 and the agent's defaults (no file hashes, `GOGC=50` for Syft):

| Target | Time | Syft memory | Temporary disk |
|---|---|---|---|
| `postgres:17` / `python:3.13` image | 5–16 s | 0.2–0.4 GB | about the image size |
| `homeassistant/home-assistant` image (3.4 GB) | 26 s | 0.9 GB | about the image size |
| `/` of a busy dev machine (35 GB of home directories) | 3 min | 2.7 GB | none |

An image scan also costs Docker about half as much CPU again, exporting the image. Memory grows with the number of files scanned, so a fixed memory limit would fail the largest targets on every run. Lower priority comes from `Nice=10`, the idle I/O class and `CPUWeight=20` on systemd, from `nice` under cron, and from `cpu_shares: 256` in the Docker snippets (`cpus: "1"` caps it hard, at about twice the scan time). `scripts/agent-bench.sh` repeats the measurements.

### How SBOMs and logs are shipped

0. On its first run the agent enrolls: `POST /api/v1/ingest/enroll {host}` with an **enrollment token** returns a **host credential** (`vxa_…`) bound to that host name. The agent keeps it in `/var/lib/labwarden/credential` (mode 0600) and sends it on every later request. A host that already has a credential cannot enroll again (`409`) until you reset it on its host page; a credential the server no longer knows (`401`) makes the agent re-enroll once.
1. `POST /api/v1/ingest/run` with `status=started` reports host facts (OS, arch, IP, agent version, interval).
2. For each target, the agent runs `syft -o syft-json`, gzips the output and sends `POST /api/v1/ingest/sbom?host=…&target=…` with `Content-Encoding: gzip`. The server stores the SBOM, answers `202 {queued, job_id}` at once and matches it on its job queue, usually within seconds; a retry of the same run and target is not matched twice. It answers `503` when the queue is backed up or less than 1 GB of disk is free. If the upload fails, the SBOM goes to a local spool (`/var/lib/labwarden/spool`, at most 20) and is re-sent on the next run.
   The server keeps the latest SBOM of every target, i.e. each host's full package list.
3. Warnings and errors go to `POST /api/v1/ingest/event` and show up under **Logs**. These include Syft failures and uploads that never arrive.
4. `POST /api/v1/ingest/run` with `status=ok|error` closes the run with the list of targets. On a successful run, targets the agent no longer reports (for example a removed container) are **retired** from the dashboard.
   On a Docker host (LabWarden 0.3.0 or later) this call also carries `images`: one entry per running container, `{container, ref, image_id, repo_digests, created}`, taken from the Docker API (`ref` is the container's `Config.Image`). It is the complete list for the host and replaces what the **Images** page showed for it; a call without `images` leaves the list alone, and `[]` means nothing runs. At most 1000 entries (more gets `400`); an entry with a bad name, reference or image ID is dropped with a warning in **Logs**. A dashboard older than the agent answers `400` to the unknown field, and the agent then reports the run once more without it, so upgrade the server first.

A host that misses more than 2.5× its reported interval is marked **stale**. A host whose last run ended in error is marked **failing**. All agent requests use `Authorization: Bearer <credential>`, and a credential speaks only for its own host: a request that names another host gets `403`. Enrollment tokens are created in Settings with an expiry (1 hour, 24 hours, 7 days or never) and an optional limit on uses; they can only enroll. Tokens and credentials are stored only as SHA-256 hashes. Repeated bad tokens from one address get `429`. Agents that already hold a valid credential keep working from that address; a new enrollment from it waits until the lockout runs out.

### Package inventory

With an admin session or a read-only API token, use `GET /api/v1/packages` to search by `q` (package name, version, package URL, host or target). Filter by `name`, `version`, `pkg_type`, `host_id`, `target_id`, `group` or `vulnerable=true`. For example, `GET /api/v1/packages?name=openssl&pkg_type=deb` lists installed versions of the Debian package. `GET /api/v1/packages/ecosystems` lists the available `pkg_type` values.

New agent and central SBOMs are indexed separately from scans, recording the first representative location reported for each Syft artifact. On startup and every five minutes, the server queues up to 25 pending targets, so existing SBOMs need no new scan. The response's `index_status` counts indexed, pending and failed live targets. An invalid SBOM or one with more than 50,000 artifacts fails indexing without failing the scan.

### Operating system support

With an admin session or a read-only API token, `GET /api/v1/eol` lists VMs and live scan targets whose OS is past end of life (`eol`) or within 90 days of it (`approaching`). It also reports the dataset timestamp, cycle count and whether refreshes are enabled. Use `GET /api/v1/hosts?eol=eol`, `?eol=approaching` or `?eol=any` (either warning). Unknown releases have no badge. Docker agents report their own Alpine container's OS, not the host's, so only VMs get a host status. Target status uses the distribution Grype identified, including for centrally scanned images.

The server starts with an embedded [endoflife.date](https://endoflife.date/) snapshot and keeps newer cached dates. On Mondays at 04:00 in `TZ`, it refreshes the dataset over HTTPS from that fixed host without following redirects. No host names, versions or inventory leave your network for this check. Set `LABWARDEN_EOL_CHECK=false` for an air-gapped installation. Local evaluation still works, and a failed refresh leaves the previous data intact. Daily and weekly digests include counts of expired hosts and targets when either is nonzero.

Raspberry Pi OS follows [Debian LTS](https://www.raspberrypi.com/for-industry/software-support/). SLES service packs have their own dates. CentOS 9 means Stream 9 and comes from the bundled snapshot, not the CentOS Linux feed. Maintainers refresh the snapshot with `scripts/gen-eol.sh`.

## Installing agents

Click **Add host** in the sidebar: it asks what you are connecting, creates an enrollment token and shows the commands with the dashboard URL and the token filled in. It also tells you when the host has enrolled. To do the same by hand, create a token in **Settings → Enrollment tokens** and follow the snippets on that page. The guides for the [Linux agent](docs/setup/agent-linux.md) and the [Docker agent](docs/setup/agent-docker.md) walk through every option. The token is only needed for the first run; revoking it later does not affect hosts that already enrolled.

The SHA-256 in Settings comes from the same dashboard as `install.sh`, so over plain http it catches a broken download, not an attacker on the network: serve the dashboard over https for that (see Security model).

**Upgrading to agent 3.0** (agents were numbered 3.x before LabWarden 0.4.0; since then they carry the LabWarden release version) breaks compatibility: the server no longer accepts ingest tokens on its ingest endpoints, and `/api/v1/ingest/report` is gone. Upgrade the server, then re-run `install.sh` on every VM and update every Docker agent. Existing tokens keep working as enrollment tokens. Re-running `install.sh` now keeps the settings in `agent.env` and needs no token on an enrolled host; the installers of LabWarden 0.4.0 and earlier rewrote `agent.env` from the settings given, so with those, pass `LABWARDEN_CA_FILE` and `LABWARDEN_DOCKER_URL` again.

```bash
# Linux VM (systemd or cron): download, check against the SHA-256 shown in Settings, run
curl -fsSL -o lw-install.sh http://labwarden.lan:8080/install.sh
echo "<sha256 from Settings>  lw-install.sh" | sha256sum -c
sudo LABWARDEN_URL=http://labwarden.lan:8080 LABWARDEN_TOKEN=<token> LABWARDEN_GROUP=homelab sh lw-install.sh
# update (or change a setting): download and check as above, then run it again; agent.env is kept
sudo sh lw-install.sh
# uninstall
sudo sh lw-install.sh --uninstall

# Docker host (the Compose snippet in Settings adds a read-only socket proxy)
docker run -d --name labwarden-agent --restart unless-stopped \
  --read-only --tmpfs /tmp --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges:true \
  --cpu-shares 256 \
  -v /var/run/docker.sock:/var/run/docker.sock:ro -v labwarden-agent-db:/var/lib/labwarden \
  -e LABWARDEN_URL=http://labwarden.lan:8080 -e LABWARDEN_TOKEN=<token> -e LABWARDEN_HOST=$(hostname) \
  ghcr.io/coronas2k/labwarden-agent:0.6.0@sha256:9e442e6a7a648484376054db61bb750789b0acfed4a9612e472e4a81549cdb7f
```

With a self-signed dashboard certificate, download the installer with `curl --cacert ca.pem …` and pass `LABWARDEN_CA_FILE=ca.pem` to it; it keeps a copy in `/etc/labwarden/ca.pem`. Docker agents take `LABWARDEN_CA_FILE` with the file mounted in.

Agent options (environment variables, or `/etc/labwarden/agent.env` on VMs):
- `LABWARDEN_HOST`, `LABWARDEN_GROUP`
- `LABWARDEN_SCAN_PATHS` (default `/`)
- `LABWARDEN_EXCLUDES`
- `LABWARDEN_SCAN_DOCKER` (`auto|true|false`)
- `LABWARDEN_DOCKER_LABEL`
- `LABWARDEN_DOCKER_URL` (`tcp://host:port` of a read-only Docker socket proxy, instead of the socket)
- `LABWARDEN_CA_FILE` (PEM CA certificate to trust for an `https://` dashboard)
- `LABWARDEN_INTERVAL`
- `LABWARDEN_SCHEDULE` (systemd `OnCalendar`)
- `LABWARDEN_CRON`

## Server configuration

| Variable | Default | |
|---|---|---|
| `LABWARDEN_ADMIN_PASSWORD` | *(generated)* | Password for the web UI, at least 12 characters. If unset, the server generates one on first start and keeps it in `$LABWARDEN_DATA/admin-password` (mode 0600, never logged); setting it deletes that file. Sessions end after 24 hours unused or 7 days in any case; changing the password, or **Settings → Sign out all sessions**, ends them all |
| `LABWARDEN_AUTH_DISABLED` | `false` | `true` runs the web UI without a password (only on a network you trust; logged every hour). Cannot be combined with a password |
| `LABWARDEN_INGEST_TOKEN` | | Optional bootstrap enrollment token (at least 16 characters, never expires). Imported once; revoking it in Settings sticks across restarts |
| `LABWARDEN_DATA` | `/data` | SQLite database, job queue (`queue.db`), stored SBOMs, session key, generated admin password, Grype DB |
| `LABWARDEN_ADDR` | `:8080` | Listen address, `host:port` (e.g. `127.0.0.1:9000`, `[::1]:8080`). The container health check probes the same address, on `127.0.0.1` when the host is empty, `0.0.0.0` or `::` |
| `LABWARDEN_TLS_CERT`, `LABWARDEN_TLS_KEY` | | PEM certificate (with its chain) and key: serve HTTPS directly, TLS 1.2 or newer. A renewed pair is picked up within a minute, or at once on `SIGHUP`. Set both or neither |
| `LABWARDEN_COOKIE_SECURE` | `false` | `true` marks the session cookie `Secure` (with the `__Host-` prefix). Automatic when the request arrives over TLS, when a trusted proxy sends `X-Forwarded-Proto: https`, or when it is for the host of an `https://` `LABWARDEN_PUBLIC_URL`. Leave it off if you ever open the dashboard over plain http: the browser drops a `Secure` cookie there, so sign-in fails (the login page says so) |
| `LABWARDEN_TRUSTED_PROXIES` | | Reverse proxies allowed to set `X-Forwarded-For` and `X-Forwarded-Proto`: IP addresses or CIDR ranges, comma-separated (e.g. `172.18.0.10`). List the proxy's own address, not its Docker network: a whole range such as `172.18.0.0/16` also covers Docker's gateway, which is where direct connections to a published port come from. Without it, the client address is the TCP peer, so login lockouts behind a proxy apply to the proxy as a whole |
| `LABWARDEN_MAX_REPORT_MB` | `256` | Maximum upload size in MB; a gzipped upload may decompress to at most 4 times that |
| `LABWARDEN_SCAN_WORKERS` | `2` | Grype processes run at once (about 115 MB each) |
| `LABWARDEN_QUEUE_MAX` | `1000` | When this many scan jobs are waiting, SBOM uploads get `503` and stay in the agent's spool. Inventory and maintenance jobs do not count |
| `LABWARDEN_EVENT_RETENTION` | `50000` | Number of log events kept |
| `LABWARDEN_METRICS` | `off` | `bearer` serves a Prometheus text exposition (0.0.4) on `GET /metrics` behind `Authorization: Bearer`; anything else answers `404`. Session cookies are never accepted, so point a scraper's bearer token at it |
| `LABWARDEN_METRICS_TOKEN` | | Optional dedicated bearer token for `/metrics` (at least 16 characters, must not start with `vxr_`, never logged or shown). A read-only `vxr_` API token works too |
| `LABWARDEN_SCHEDULER` | `true` | Central registry scans |
| `LABWARDEN_DB_UPDATE_AT` | `03:00` | Daily time (`HH:MM`, in `TZ`) to check for a new Grype DB. After a new one, every stored SBOM is matched again, so new CVEs show up without an agent run. On start the DB is only checked when it is missing or older than 36 hours. |
| `TZ` | `UTC` | Time zone for `LABWARDEN_DB_UPDATE_AT`, `LABWARDEN_NOTIFY_DIGEST_AT` and the weekly OS support refresh, e.g. `Europe/Amsterdam` |
| `LABWARDEN_NOTIFY_URL` | *(empty: off)* | Webhook for alerts. Never logged or shown in the UI. |
| `LABWARDEN_NOTIFY_FORMAT` | `json` | `json` posts `{title, text, content, message, host, target, link, findings}`. `ntfy` posts plain text with ntfy headers. |
| `LABWARDEN_NOTIFY_MIN_SEVERITY` | `Critical` | `Critical`, `High`, `Medium` or `Low` |
| `LABWARDEN_NOTIFY_KEV` | `true` | Also alert on known-exploited (CISA KEV) findings below that severity |
| `LABWARDEN_NOTIFY_GROUPS` | *(all)* | Comma-separated host groups that alert; other groups are dropped |
| `LABWARDEN_NOTIFY_FIXABLE_ONLY` | `false` | `true` alerts only on findings with a released fix |
| `LABWARDEN_NOTIFY_WINDOW` | `60s` | New findings are coalesced over this window before one alert is sent (at least `30s`) |
| `LABWARDEN_NOTIFY_OP` | `false` | `true` also sends operational alerts: stale or failing hosts, outdated images with critical/KEV findings, and a Grype DB update that keeps failing. Each alerts on change, not every check |
| `LABWARDEN_NOTIFY_DIGEST` | `off` | `daily` or `weekly` (Monday) sends a summary instead of only per-finding alerts |
| `LABWARDEN_NOTIFY_DIGEST_AT` | `07:30` | Digest send time (`HH:MM`, in `TZ`) |
| `LABWARDEN_EOL_CHECK` | `true` | Set to `false` to stop all endoflife.date requests and use local [OS support dates](#operating-system-support) only |
| `LABWARDEN_IMAGE_CHECK` | `true` | `false` stops all registry calls for the Images page (air-gapped installs); images then stay *Not checked* |
| `LABWARDEN_IMAGE_CHECK_INTERVAL` | `24h` | How often each running image is checked upstream (a Go duration, at least `1h`) |
| `LABWARDEN_IMAGE_REGISTRIES` | | Registries the server may ask besides the defaults, comma-separated host names (e.g. `registry.example.com:5000`). Defaults: `docker.io`, `ghcr.io`, `quay.io`, `lscr.io`, `gcr.io`, `registry.k8s.io`, `mcr.microsoft.com`, `public.ecr.aws`. A registry with credentials is allowed too |
| `DOCKER_CONFIG` | | Directory holding a Docker `config.json` with registry credentials, read by the image checks and by Syft for central scans. Only inline `auths` are used: credential helpers and `credsStore` are not in the image. Never shown in the UI or logged; Settings lists only the registry names |
| `SYFT_REGISTRY_AUTH_AUTHORITY`, `…_USERNAME`, `…_PASSWORD`, `…_TOKEN` | | One registry's credentials, for central scans and the image checks (the older `GRYPE_REGISTRY_AUTH_*` names work too) |
| `LABWARDEN_PUBLIC_URL` | | Dashboard URL, used for links in alerts. Browsers on this origin pass the cross-site request check even when a reverse proxy rewrites the `Host` header; without it, the proxy must pass `Host` through |

### Alerts

After each stored report, LabWarden compares the findings with the target's previous scan and queues the new ones in the database. Every `LABWARDEN_NOTIFY_WINDOW` the queue is flushed into coalesced alerts: all re-match findings across hosts become one message, scan findings become one message per host. Only findings at or above `LABWARDEN_NOTIFY_MIN_SEVERITY` alert, plus new known-exploited ones when `LABWARDEN_NOTIFY_KEV` is on; `LABWARDEN_NOTIFY_GROUPS` limits alerting to those host groups and `LABWARDEN_NOTIFY_FIXABLE_ONLY` to findings with a fix. Each vulnerability appears once per target, KEV first, and a message shows at most 10. A target's first scan counts every finding as new. Vulnerabilities triaged as *ignored* or *false positive* at flush time — globally, by group, host or target — do not alert. A failed delivery is retried on the next flush and dropped after five attempts.

With `LABWARDEN_NOTIFY_OP`, the same webhook also gets operational alerts, each once per change: a host that goes stale or reports a failed run (alerting again after it recovered), a running image that is both outdated upstream and has critical or KEV findings, and a Grype DB update that keeps failing. `LABWARDEN_NOTIFY_DIGEST` adds a daily or Monday summary of new, fixed and open exposure at `LABWARDEN_NOTIFY_DIGEST_AT`.

**Settings → System → Send test** checks the setup. A failed delivery shows up under **Logs**.

## Security model

Report vulnerabilities as described in [SECURITY.md](SECURITY.md). For a plain-language walk-through of every safeguard and a deployment checklist, see [docs/security-architecture.md](docs/security-architecture.md).

**Who can do what.**
- **The admin** (one password) can do everything in the web UI. Sessions live on the server and can be ended from Settings. Logins are throttled per address and in total.
- **A read-only API token (`vxr_…`)** can only `GET` an affirmative allowlist of dashboard read endpoints (and `/metrics` when `LABWARDEN_METRICS=bearer`), within its expiry. It cannot mutate anything or read secrets, logs, system status or raw SBOM exports.
- **An enrollment token** can only enroll new hosts, within its expiry and host limit. It cannot read anything or report for a host.
- **A host credential** can only report for its own host: SBOMs, events and run status. It cannot read the dashboard. A stolen credential can feed false data for that one host until you reset it on the host's page; also revoke the token that enrolled it.
- **The server never sends anything to agents.** Agents only push, so a compromised dashboard cannot run code on them. The installer is the exception: it runs as root, so download it, check its SHA-256 against Settings, then run it. It checks Syft against pinned checksums and the agent script against the checksum the dashboard put in it.

**TLS.** Without TLS, the admin password, enrollment tokens, host credentials and SBOMs cross the network in clear text. Settings, the installer and the agents warn about this when the dashboard is not on the same machine. Either:
- set `LABWARDEN_TLS_CERT` and `LABWARDEN_TLS_KEY`, which serve HTTPS directly and pick up renewed certificates; agents with a private CA use `LABWARDEN_CA_FILE`; or
- put the dashboard behind an HTTPS reverse proxy, with `LABWARDEN_TRUSTED_PROXIES` set to the proxy's address (so login throttling sees real client addresses) and `LABWARDEN_PUBLIC_URL` set to the `https://` URL.

**Outbound calls.** Besides the daily Grype DB download, the server makes two other outbound calls:
- **Container registries** (for central scans and the Images page's update checks). Image names come from agents, so a compromised host could otherwise make the server send requests to any address on your network. The checks only go to registries on an allowlist (the well-known public ones, `LABWARDEN_IMAGE_REGISTRIES`, and registries you gave credentials for), and every request is checked against it, redirects and token servers included: a token server is allowed only when an allowed registry names it. Other images stay *Not checked*. Credentials are sent only to their own registry. `LABWARDEN_IMAGE_CHECK=false` turns the checks off.
- **OS support dates** (`https://endoflife.date/api/v1/products/`), refreshed weekly for a fixed list of products without following redirects; no host names, versions or inventory leave your network. `LABWARDEN_EOL_CHECK=false` turns the refresh off and uses the embedded snapshot or cached dates only.

**Docker.** Access to the Docker socket is root on that host, even when it is mounted `:ro`. Prefer a socket proxy that allows only `GET` on containers and images, such as `tecnativa/docker-socket-proxy` with `CONTAINERS=1 IMAGES=1 POST=0`, and point the agent at it with `LABWARDEN_DOCKER_URL` (see the Compose snippet in Settings). The shipped `docker-compose.yml` runs the dashboard with a read-only root filesystem, no capabilities and `no-new-privileges`. The testbed's Docker agent in `docker-compose.dev.yml` runs the same way, except that it keeps `DAC_OVERRIDE` to unpack container filesystems. The VM agent's systemd unit is sandboxed the same way.

**Supply chain.** The dashboard image comes from GHCR (`ghcr.io/coronas2k/labwarden`), and `docker-compose.yml` pins it by tag and multi-arch index digest. The other images LabWarden ships and runs (the agent image, base and tool images, and the socket proxy) are pinned by tag and digest too; the build-and-test containers in `scripts/` are pinned by tag. `scripts/test.sh` runs `govulncheck` and `npm audit` for production dependencies. Each week, `.github/workflows/image-scan.yml` scans the published images with the same pinned Grype and lists fixable findings in the repository's Security tab. From v0.2.1, each release signs a build provenance attestation for both images, and its [GitHub Release](https://github.com/coronas2k/labwarden/releases) lists their digests. Check an image before you pin it:

```sh
gh attestation verify oci://ghcr.io/coronas2k/labwarden@sha256:<digest> --repo coronas2k/labwarden
```

**Upgrading to the hardened release** breaks compatibility: the admin password needs at least 12 characters, and every agent must be re-installed (see Installing agents).

**Generated admin password.** The server no longer refuses to start without `LABWARDEN_ADMIN_PASSWORD`: it generates one on first start and stores it in the data volume. Show it with `docker compose exec labwarden cat /data/admin-password`. A password you set keeps working, and setting one deletes the generated file.

**Published dashboard image.** `docker-compose.yml` now runs the published image and no longer builds from source or holds the testbed. In an existing clone, `git pull`, then `docker compose pull && docker compose up -d` switches to it and keeps the data volume. To keep building from source, run `scripts/dev-env.sh` once (see Development).

## Development

Development uses a clone and `docker-compose.dev.yml`, an override on top of `docker-compose.yml` that builds the dashboard from source and adds the proving ground. `scripts/dev-env.sh` writes a `.env` with random development secrets and `COMPOSE_FILE=docker-compose.yml:docker-compose.dev.yml`, so plain `docker compose` commands use both files. With `COMPOSE_FILE` set, Compose no longer loads `docker-compose.override.yml` by itself; add it to `COMPOSE_FILE` if you use one.

```bash
scripts/dev-env.sh                               # .env with an admin password, bootstrap token and COMPOSE_FILE
docker compose up -d --build                     # http://localhost:8080 (password: grep LABWARDEN_ADMIN_PASSWORD .env)
docker compose --profile testbed up -d --build   # plus the proving ground
scripts/test.sh     # go vet + go test, web lint + typecheck + build, shellcheck (all in containers)
scripts/test.sh go  # one or more sections only: go, web, vuln, shell
scripts/e2e.sh      # full stack + testbed: known CVEs, triage, central scans and retirement end to end
scripts/screenshots.sh  # every page in light and dark at three widths, into screenshots/ (for reviewing UI changes)
scripts/go.sh …     # any go command in the pinned toolchain container
scripts/npm.sh …    # any npm command for web/
```

The proving ground runs a deliberately vulnerable "VM" (Debian 12 with log4j 2.14.1, old Django and lodash manifests) and a Docker agent watching an outdated Alpine container.

> `testbed/` pins deliberately vulnerable software. Never reuse those images or versions anywhere else.

### Releasing

Releases come from [release-please](https://github.com/googleapis/release-please) (`.github/workflows/release-please.yml`, `release-please-config.json`). Each push to `main` updates one open release PR, "chore: release X.Y.Z". It holds the next version, worked out from the conventional commits since the last release, a new section in `CHANGELOG.md`, and the agent's `AGENT_VERSION`. Before 1.0, `feat` and breaking changes bump the minor version and `fix` and `perf` bump the patch version. `docs`, `test`, `ci` and `chore` commits never start a release.

Merging the release PR creates the tag `vX.Y.Z` and a draft GitHub Release with the changelog, then runs the release workflow (`.github/workflows/release.yml`) on the tag. It runs `scripts/test.sh`, then publishes `ghcr.io/coronas2k/labwarden` and `ghcr.io/coronas2k/labwarden-agent` for `linux/amd64` and `linux/arm64`, tagged `X.Y.Z`, `X.Y` and `latest`, with SBOM and provenance attestations. The agent is published first, and the dashboard's agent snippets (the Add host sheet and Settings) embed that agent's tag and index digest, so each release shows its own agent. The workflow then adds both images to the release notes, publishes the release and opens a follow-up PR, "chore: pin vX.Y.Z images by tag and index digest". That PR pins the new tag and multi-arch index digest everywhere the old one appears: the dashboard image in `docker-compose.yml`, the agent image in the fallback for non-release builds (`web/src/lib/agent.ts`), `docs/setup/agent-docker.md` and this README. Review and merge it like any other PR.

Pushing a tag by hand (`git tag vX.Y.Z && git push origin vX.Y.Z`) still runs the release workflow, as a fallback; the release then gets GitHub's generated notes, and `.release-please-manifest.json` must be set to that version in a PR afterwards.

## License

LabWarden is licensed under the [GNU Affero General Public License v3.0](LICENSE).

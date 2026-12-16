# Local Development Setup

All code, tests, builds, and documentation tooling in LabWarden run **inside pinned Docker containers** — never install or run Go or Node directly on your host for this repository.

## Prerequisites

- Docker Engine and Docker Compose v2.24+
- A local clone of [`coronas2k/labwarden`](https://github.com/coronas2k/labwarden)

## 1. Generate a development `.env`

```bash
scripts/dev-env.sh
```

This creates a gitignored `.env` with random development credentials and sets:

```bash
COMPOSE_FILE=docker-compose.yml:docker-compose.dev.yml
```

Because `COMPOSE_FILE` combines the production Compose file with the development override, plain `docker compose` commands automatically build the dashboard from source and include the optional `testbed` profile.

::: info Custom overrides
When `COMPOSE_FILE` is set, Docker Compose no longer loads `docker-compose.override.yml` automatically. Append it to `COMPOSE_FILE` if you use one.
:::

## 2. Run the dashboard from source

```bash
docker compose up -d --build
# Dashboard: http://localhost:8080
# Password:  grep LABWARDEN_ADMIN_PASSWORD .env
```

To start the proving ground alongside the dashboard (a deliberately vulnerable Debian 12 "VM" plus a Docker agent watching an outdated Alpine container):

```bash
docker compose --profile testbed up -d --build
```

::: danger Proving ground safety
`testbed/` intentionally pins vulnerable software (`log4j 2.14.1`, outdated Django/lodash manifests, old Alpine). Never reuse `testbed/` pins or images anywhere outside the testbed.
:::

## 3. Container helper scripts

| Script | Purpose |
|---|---|
| `scripts/go.sh <args…>` | Run any `go` command inside the pinned Go toolchain container matching `Dockerfile` |
| `scripts/npm.sh <args…>` | Run any `npm` command inside `web/` in the pinned Node 24 container |
| `scripts/docs.sh <args…>` | Run any `npm` command inside `docs/` (`scripts/docs.sh run dev` serves docs at `http://127.0.0.1:5173/labwarden/`) |
| `scripts/gen-eol.sh` | Refresh the embedded `server/internal/eol/data/endoflife.json` snapshot |
| `scripts/agent-bench.sh` | Reproduce Syft scan duration and memory measurements |

## Repository layout

| Path | Contents |
|---|---|
| `server/cmd/labwarden` | Go server entrypoint, password generation, TLS reload |
| `server/internal/*` | `api`, `eol`, `grype`, `jobs`, `metrics`, `notify`, `packages`, `registry`, `sboms`, `scanner`, `store` |
| `web/` | React 19 + Vite + Chakra UI v3 frontend (embedded into the Go binary) |
| `agent/` | POSIX `sh` agent, `install.sh`, and Docker agent image |
| `docs/` | VitePress documentation site, brand masters (`docs/brand/`), screenshots (`docs/images/`) |
| `testbed/` | Proving ground containers for end-to-end tests |

## Brand and UI rules

Read [`docs/brand/GUIDELINES.md`](https://github.com/coronas2k/labwarden/blob/main/docs/brand/GUIDELINES.md) before modifying the UI or documentation theme:

- Use the semantic theme tokens (`canvas`, `surface`, `brand`, `fg.muted`) rather than raw hex values.
- Keep Signal orange (`#FF5A1F`) exclusively for the logo diamond and CISA KEV markers.
- Never retype the **LabWarden** wordmark in a font — always use the SVG lockups or `Brand.tsx` components.

# Image Update Tracking

The **Images** page tracks every running Docker container's image across your fleet, grouped by repository, tag, and digest, alongside its build age, open vulnerability/KEV counts, and running containers.

## What LabWarden checks

On a Docker host, the final `POST /api/v1/ingest/run` call includes the running container list (`container`, `ref`, `image_id`, `repo_digests`, `created`) read from Docker.

The server then checks each eligible image upstream:

1. **Newer build on the same tag:** Sends a lightweight `HEAD` request to compare the registry's current digest for the running tag against the running image's digest. Docker Hub does not count `HEAD` requests against pull rate limits.
2. **Newer version tag:** Fetches the repository's tag list once to detect newer semantic versions both within the same major release and across major releases.

### Image statuses

| Status | Meaning |
|---|---|
| `current` | Running digest matches upstream and no newer version tag was detected |
| `outdated` | Upstream tag points to a newer build or a newer version tag is available |
| `pinned` | Container is pinned by explicit `@sha256:…` digest |
| `local` | Image has no registry digest (for example, built locally on the classic image store) |
| `unchecked` | Registry checks are off, not yet run, or the registry is not on the allowlist |
| `not_found` | Tag or repository was not found upstream (e.g. removed or private without credentials) |
| `error` | Upstream check failed (network error, rate limit, auth failure) |

## Scheduling and rate-limit etiquette

- New images reported by an agent are queued for checking within minutes.
- Existing images are re-checked every `LABWARDEN_IMAGE_CHECK_INTERVAL` (default `24h`, minimum `1h`).
- **One worker at a time:** The `registry` River queue runs a single worker with a 20-second timeout per request.
- **Graceful backoff:** Receiving HTTP `429` stops checking that repository until the next scheduled round instead of hammering the registry.
- Clicking **Images → Check now** queues an immediate sweep of all eligible repositories.

## SSRF defense and registry allowlist

Because image references originate on agents, LabWarden enforces a strict transport-level allowlist on every request — including redirects and registry auth token endpoints:

- Default public registries: `docker.io`, `ghcr.io`, `quay.io`, `lscr.io`, `gcr.io`, `registry.k8s.io`, `mcr.microsoft.com`, `public.ecr.aws`.
- Additional registries you list in `LABWARDEN_IMAGE_REGISTRIES` or provide credentials for via `DOCKER_CONFIG` / `SYFT_REGISTRY_AUTH_*`.
- Any redirect to a host outside the allowlist is refused. Set `LABWARDEN_IMAGE_CHECK=false` to disable all registry calls completely.

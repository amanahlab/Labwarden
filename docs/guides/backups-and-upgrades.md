# Backups & Upgrades

All persistent LabWarden state lives in a single Docker volume (`labwarden_labwarden-data`): SQLite databases (`labwarden.db`, `queue.db`), stored gzipped SBOMs, the session signing key, and the generated admin password (if used).

## Backing up the dashboard

Stop the dashboard briefly so SQLite WAL files are flushed cleanly, archive the volume while excluding regenerable caches and the plaintext generated password, then restart:

```bash
mkdir -p backups && chmod 700 backups
docker compose stop labwarden
docker run --rm \
  -v labwarden_labwarden-data:/data:ro \
  -v "$PWD/backups:/backup" \
  alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc \
  tar czf "/backup/labwarden-$(date +%F).tar.gz" -C /data \
    --exclude ./grype-db --exclude ./tmp --exclude ./admin-password .
docker compose start labwarden
```

::: warning Treat backups as sensitive
Archives contain your full host/package inventory and the session signing key. Enrollment tokens, host credentials, and API tokens inside SQLite are stored only as SHA-256 hashes. Keep backup files private.
:::

Never run `docker compose down -v` — `-v` permanently deletes the data volume.

## Restoring from a backup

1. Stop LabWarden (`docker compose stop labwarden`).
2. Extract the archive into the `labwarden_labwarden-data` volume.
3. Start LabWarden (`docker compose start labwarden`).
4. On start, the server re-downloads the Grype DB automatically.
5. If `LABWARDEN_ADMIN_PASSWORD` is unset, LabWarden generates a new admin password (ending existing sessions); inspect it with `docker compose exec labwarden cat /data/admin-password`.
6. Review **Settings → Read-only API tokens** — any `vxr_` token that was active when the backup was taken will still be valid until it expires or is revoked.

## Upgrading LabWarden

Always upgrade the **server first**, then update agents.

### 1. Upgrade the server

Each release pins the new dashboard tag and multi-arch index digest in `docker-compose.yml`:

```bash
curl -fsSLO https://raw.githubusercontent.com/coronas2k/labwarden/main/docker-compose.yml
docker compose pull && docker compose up -d
```

Database schema migrations are additive and run automatically on startup. Check the [GitHub Releases](https://github.com/coronas2k/labwarden/releases) notes before upgrading for any breaking changes.

### 2. Verify image provenance (optional)

Every release image carries a signed SLSA build provenance attestation:

```bash
gh attestation verify oci://ghcr.io/coronas2k/labwarden@sha256:<digest> --repo coronas2k/labwarden
gh attestation verify oci://ghcr.io/coronas2k/labwarden-agent@sha256:<digest> --repo coronas2k/labwarden
```

### 3. Upgrade agents

Hosts running an older agent version are flagged in the **Hosts** view.

- **Linux VMs:** Copy the update commands from **Settings → Connect a host → Linux VM → Update an installed Linux agent** (download `install.sh`, verify SHA-256, run `sudo sh lw-install.sh`). Current installers preserve `/etc/labwarden/agent.env` and require no enrollment token on an already enrolled host.
- **Docker hosts:** Update the pinned `ghcr.io/coronas2k/labwarden-agent:<tag>@sha256:<digest>` image in your agent's `compose.yaml` from **Settings → Connect a host → Docker Compose**, then run `docker compose pull && docker compose up -d`.

## Historical upgrade notes

- **Upgrading from pre-0.4.0 / legacy agent 2.x:** The hardened release broke compatibility — the admin password must be at least 12 characters, `/api/v1/ingest/report` was removed, and every agent must re-enroll for a per-host credential. Installers from `0.4.0` and earlier rewrote `agent.env`, so pass `LABWARDEN_CA_FILE` and `LABWARDEN_DOCKER_URL` again when upgrading from those versions.
- **Switching from a source build to the published image:** In an existing clone, run `git pull && docker compose pull && docker compose up -d`. Your existing `labwarden_labwarden-data` volume and settings stay intact.

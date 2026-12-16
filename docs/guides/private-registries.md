# Private Registries

LabWarden contacts container registries for two features:

- **Image update checks** (the **Images** page compares running container digests and tags against upstream registries)
- **Central registry scans** (**Settings → Central scans** catalogs `registry:<ref>` with Syft directly from the server)

To authenticate against private registries, supply read-only pull credentials through either a mounted Docker `config.json` (recommended for multiple registries) or `SYFT_REGISTRY_AUTH_*` environment variables (for a single registry).

## Option 1: Mounted Docker `config.json` (recommended)

1. Create a private `registry-auth/config.json` next to `docker-compose.yml` using read-only pull tokens:

   ```json
   {
     "auths": {
       "registry.example.com:5000": {
         "username": "reader",
         "password": "<pull-token>"
       },
       "ghcr.io": {
         "username": "<github-user>",
         "password": "<read:packages-token>"
       }
     }
   }
   ```

   ::: warning Inline `auths` only
   Do not copy a desktop `~/.docker/config.json` that uses `credsStore` or `credHelpers`. Those delegate to host credential helpers that do not exist inside the LabWarden container.
   :::

2. Restrict file ownership and permissions so only the LabWarden container user (`uid 10001`) can read it:

   ```bash
   sudo chown 10001 registry-auth/config.json
   sudo chmod 600 registry-auth/config.json
   ```

3. Mount the file read-only in `docker-compose.override.yml`:

   ```yaml
   services:
     labwarden:
       volumes:
         - ./registry-auth/config.json:/run/secrets/registry/config.json:ro
   ```

4. Point `DOCKER_CONFIG` at that directory in `.env` and apply:

   ```bash
   DOCKER_CONFIG=/run/secrets/registry
   ```

   ```bash
   docker compose up -d
   ```

## Option 2: Single registry via environment variables

For one private registry, you can set credentials directly in `.env` (keep `.env` at mode `0600`):

```bash
SYFT_REGISTRY_AUTH_AUTHORITY=registry.example.com:5000
SYFT_REGISTRY_AUTH_USERNAME=reader
SYFT_REGISTRY_AUTH_PASSWORD=<pull-token>
# Or for bearer token auth:
# SYFT_REGISTRY_AUTH_TOKEN=<token>
```

Legacy `GRYPE_REGISTRY_AUTH_*` variable names continue to work and are passed through.

## Registry allowlist behavior

To protect your internal network from SSRF via untrusted image names, LabWarden only contacts registries on its allowlist:

- **Default public registries:** `docker.io`, `ghcr.io`, `quay.io`, `lscr.io`, `gcr.io`, `registry.k8s.io`, `mcr.microsoft.com`, `public.ecr.aws`.
- **Registries with credentials:** Automatically added to the allowlist — you do not need to repeat them in `LABWARDEN_IMAGE_REGISTRIES`.
- **Additional unauthenticated internal registries:** Add comma-separated host names (with port if non-standard) via `LABWARDEN_IMAGE_REGISTRIES=registry.example.com:5000`.

## Verify

Open **Settings → System → Image updates**. Under **With credentials**, LabWarden lists the registry host names it loaded. Credential values are never stored in SQLite, displayed in the UI, or written to logs.

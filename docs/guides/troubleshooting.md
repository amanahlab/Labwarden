# Troubleshooting

Common issues when operating LabWarden and how to resolve them cleanly.

## Sign-in fails immediately after entering the right password

**Symptom:** Submitting the admin password redirects back to the login screen, or the login page warns about secure cookies over HTTP.

**Cause:** `LABWARDEN_COOKIE_SECURE=true` is set (or `LABWARDEN_PUBLIC_URL` starts with `https://`) while your browser is connecting over plain `http://`. Browsers silently discard `Secure` / `__Host-` cookies on plain HTTP.

**Fix:**
- Connect over HTTPS via [Caddy](/setup/reverse-proxy-caddy), [nginx](/setup/reverse-proxy-nginx), or [direct TLS](/setup/server-docker-compose#https-without-a-reverse-proxy), **or**
- Remove `LABWARDEN_COOKIE_SECURE=true` and use an `http://` `LABWARDEN_PUBLIC_URL` if you are only testing locally over plain HTTP.

## Login lockouts show the reverse proxy's IP instead of your client IP

**Symptom:** **Logs** reports `failed admin login from 172.30.0.10` (or another Docker IP), locking out every user behind the proxy.

**Cause:** LabWarden ignores `X-Forwarded-For` unless the TCP peer matches `LABWARDEN_TRUSTED_PROXIES`.

**Fix:**
1. Assign your reverse proxy a fixed IP on the Compose network (for example `172.30.0.10`).
2. Set `LABWARDEN_TRUSTED_PROXIES=172.30.0.10` in `.env` — list only the proxy's address, never a broad subnet like `172.18.0.0/16`.
3. Confirm your proxy overwrites `X-Forwarded-For` (nginx must use `proxy_set_header X-Forwarded-For $remote_addr;`, not `$proxy_add_x_forwarded_for`).
4. Apply with `docker compose down && docker compose up -d`.

## Agent enrollment returns `409 Conflict`

**Symptom:** Running the installer or starting a Docker agent fails enrollment with HTTP `409`.

**Cause:** A host with that exact `LABWARDEN_HOST` name already has an active credential on the server (for example, after rebuilding a VM or deleting the Docker agent's `labwarden-agent-db` volume).

**Fix:**
1. In the dashboard, open **Hosts → `<host>`** and click **Reset credential**.
2. Re-run the agent with a valid enrollment token.

Never run both a Linux VM agent and a Docker agent under the same `LABWARDEN_HOST` name.

## Agent gets `503 Service Unavailable` and spools SBOMs

**Symptom:** Agent logs show `503` on `POST /api/v1/ingest/sbom` and SBOMs accumulate in `/var/lib/labwarden/spool`.

**Cause:** The server refuses new SBOM uploads when either:
- Pending scan jobs exceed `LABWARDEN_QUEUE_MAX` (default `1000`), or
- Free disk space on `LABWARDEN_DATA` drops below **1 GB**.

**Fix:**
- Check free disk space on the server volume (`df -h`). The Grype DB requires ~3.4 GB plus room for atomic swaps during nightly updates (~10 GB free recommended).
- Inspect queue backlog in **Settings → System**. If your server has spare CPU and RAM (~115 MB per worker), raise `LABWARDEN_SCAN_WORKERS` slightly.
- Spool files (up to 20 per host) re-send automatically on the next run once the server recovers.

## Host is marked `stale` or `failing`

- **Stale:** The host has missed more than **2.5×** its reported `LABWARDEN_INTERVAL`. If you customized `LABWARDEN_SCHEDULE` or `LABWARDEN_CRON` on a Linux VM (for example to once daily), make sure `LABWARDEN_INTERVAL` matches (e.g. `86400`).
- **Failing:** The agent's last run finished with `status=error`. Open **Logs** filtered by that host name, or inspect local agent output:
  - systemd: `journalctl -u labwarden-agent -n 100`
  - cron: `tail -n 100 /var/log/labwarden-agent.log`
  - Docker agent: `docker compose logs --tail=100 labwarden-agent`

## Agent fails TLS verification or gets redirected

**Symptom:** `curl` reports a certificate error, or fails with an unexpected HTTP `301`/`302`.

**Cause:** Agents intentionally **never follow HTTP redirects** and **always verify TLS certificates**.

**Fix:**
- Point `LABWARDEN_URL` directly at the `https://` address (not an `http://` URL that redirects to HTTPS).
- For a private CA or Caddy `tls internal`, pass the CA certificate via `LABWARDEN_CA_FILE`.

## Running images stay `Not checked`

**Cause:** Either `LABWARDEN_IMAGE_CHECK=false`, the image's registry is not on the allowlist, or the image has no registry digest (for example, a locally built image).

**Fix:**
- Check **Settings → System → Image updates** to verify checks are enabled and see the allowed registries.
- Add private or self-hosted registries via `LABWARDEN_IMAGE_REGISTRIES` or mount credentials as described in [Private Registries](/guides/private-registries).
- Click **Images → Check now** to trigger an immediate sweep.

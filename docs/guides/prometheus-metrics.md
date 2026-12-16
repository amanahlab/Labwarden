# Prometheus Metrics

LabWarden can expose fleet vulnerability, host health, image status, Grype DB age, and job queue gauges in Prometheus text exposition format (`0.0.4`) on `GET /metrics`.

By default, `/metrics` is turned off and responds with plain-text `404`.

## 1. Enable the endpoint

Add `LABWARDEN_METRICS=bearer` to `.env` next to `docker-compose.yml` and restart:

```bash
LABWARDEN_METRICS=bearer
# Optional: set a dedicated scraper token (>= 16 chars, must not start with vxr_)
# LABWARDEN_METRICS_TOKEN=
```

```bash
docker compose up -d
```

## 2. Choose a bearer credential

`/metrics` accepts **only** `Authorization: Bearer <token>`. Admin session cookies are always refused with `401` so a browser session cannot accidentally expose scrape data.

You have two token options:

- **Managed read-only API token (`vxr_…`, recommended):** Create one in **Settings → Read-only API tokens** with an expiry date. You can rotate or revoke it in the UI without restarting the server, and valid `vxr_` tokens are not blocked behind shared NAT if another client sends bad tokens.
- **Dedicated static token (`LABWARDEN_METRICS_TOKEN`):** At least 16 characters, cannot start with `vxr_`, compared in constant time on SHA-256 sums, and never logged or displayed in the UI.

## 3. Configure Prometheus

Store the token in a root/prometheus-readable file (mode `0600`) and point Prometheus at `/metrics`:

```yaml
scrape_configs:
  - job_name: labwarden
    scheme: https
    scrape_interval: 60s
    static_configs:
      - targets: ["labwarden.example.lan"]
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/labwarden-token
```

If LabWarden uses a private CA, add `tls_config: { ca_file: /etc/prometheus/certs/ca.pem }` to the scrape job.

## 4. Verify

```bash
curl -fsS -H "Authorization: Bearer <token>" https://labwarden.example.lan/metrics | head -n 20
```

You should see `# HELP labwarden_info ...` followed by gauge samples. See the [Prometheus Metrics Reference](/reference/metrics) for the complete list of metric names, fixed label sets, and cardinality guarantees.

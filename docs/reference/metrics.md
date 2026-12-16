# Prometheus Metrics Reference

When `LABWARDEN_METRICS=bearer` is set, `GET /metrics` serves Prometheus text exposition format (`0.0.4`) with `Cache-Control: no-store`.

- **Disabled (`LABWARDEN_METRICS=off`, default):** Returns plain-text `404` (`metrics disabled`), never the SPA fallback.
- **Auth:** Requires `Authorization: Bearer <token>` with either a read-only `vxr_` API token or `LABWARDEN_METRICS_TOKEN`. Session cookies are never accepted (`401`).
- **Low-cardinality contract:** Every label value comes from a small fixed enum below, except `group` on `labwarden_group_findings` (bounded by your host groups). Host names, target names, image names, and CVE IDs are never emitted as labels.

## Exported metrics

All metrics are Prometheus **gauges** rendered from a single consistent database snapshot per scrape.

| Metric | Labels | Description |
|---|---|---|
| `labwarden_info` | `version` | Build information; always `1` |
| `labwarden_findings` | `severity` | Active findings (`open` or `acknowledged`) by severity |
| `labwarden_findings_fixable` | *(none)* | Active findings that have a released fix |
| `labwarden_vulnerabilities` | `severity` | Distinct active vulnerabilities by severity |
| `labwarden_kev_vulnerabilities` | *(none)* | Distinct active vulnerabilities on the CISA KEV list |
| `labwarden_group_findings` | `group` | Active findings per host group (emitted when at least one group exists, sorted by group name) |
| `labwarden_hosts` | `status` | Enrolled hosts by health status |
| `labwarden_targets` | *(none)* | Active (non-retired) scan targets |
| `labwarden_images` | `status` | Running container images by upstream check status |
| `labwarden_grype_db_ready` | *(none)* | `1` if a Grype vulnerability database is loaded, `0` otherwise |
| `labwarden_grype_db_age_seconds` | *(none)* | Age of the loaded Grype database in seconds (omitted until ready) |
| `labwarden_queue_jobs` | `state` | Background River jobs by state |

## Fixed label sets

Fixed enums are always emitted in full (including `0` values) so dashboards and alerts work reliably even on an empty fleet:

- **`severity`:** `Critical`, `High`, `Medium`, `Low`, `Negligible`, `Unknown`
- **`status` (`labwarden_hosts`):** `ok`, `stale`, `failing`
- **`status` (`labwarden_images`):** `local`, `pinned`, `unchecked`, `current`, `outdated`, `not_found`, `error`
- **`state` (`labwarden_queue_jobs`):** `queued`, `running`, `image_checks`

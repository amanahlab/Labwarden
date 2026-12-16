# Package Inventory & SBOM Export

Because LabWarden retains the latest gzipped Syft JSON SBOM for every active target, you can search installed packages across your entire fleet — even when no CVE currently applies — and export raw SBOMs for external auditing or incident response.

## Fleet-wide package inventory

The **Inventory** page (and `GET /api/v1/packages`) answers questions like *"Where is OpenSSL 3.0.x installed across all VMs and containers?"* or *"Which hosts run a specific npm or Python package?"*

Each row aggregates by **package name, version, and ecosystem (`pkg_type`)**, showing:

- Hosts and scan targets where it appears
- First representative installation path recorded by Syft
- Distinct active vulnerability and CISA KEV counts for that exact package version

### Asynchronous indexing

Package indexing runs as a separate background job on River so it never delays vulnerability matching:

- Every newly stored agent or central SBOM queues a streaming Syft JSON parse.
- On startup and every 5 minutes, the server queues up to 25 unindexed live targets so existing SBOMs are backfilled without re-scanning hosts.
- `GET /api/v1/packages` returns an `index_status` summary counting `indexed`, `pending`, and `failed` live targets.
- **Safety cap:** A malformed SBOM or one containing more than **50,000 artifacts** fails indexing without failing the vulnerability scan.

## Raw SBOM export

Any live target with a stored SBOM can be downloaded as raw Syft JSON from the host's page or via `GET /api/v1/targets/{id}/sbom`.

### Security properties

- **Admin session only:** Raw SBOMs carry metadata beyond the summarized package table, so read-only API tokens (`vxr_…`) receive `401` on this endpoint.
- **Bounded streaming decompression:** The gzipped SBOM is decompressed directly to the HTTP stream with a hard byte cap — it is never buffered whole in RAM, and a corrupt or oversized archive aborts the transfer cleanly.
- **Safe filenames:** The `Content-Disposition` filename sanitizes host and target names (stripping quotes, newlines, and `..`) so agent-controlled strings cannot inject headers.

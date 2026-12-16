# OS End-of-Life Tracking

LabWarden flags VMs and scan targets whose operating system or container base image has reached end of life (`eol`) or will reach it within **90 days** (`approaching`). Warnings appear on **Overview**, **Hosts**, in daily/weekly alert digests (whenever expired counts are nonzero), and via `GET /api/v1/eol`.

## How host vs target EOL works

- **VMs (Linux host agent):** Evaluated at the host level using the OS reported from `/etc/os-release`, and at the target level using the distribution Grype identifies inside each SBOM.
- **Docker hosts:** A Docker agent reads `/etc/os-release` from inside its own Alpine container rather than the host OS, so Docker hosts do **not** receive a host-level EOL badge. Instead, every container image target (and centrally scanned registry image) is evaluated individually from Grype's detected base distribution.
- **Unknown releases:** Distributions or versions without a known lifecycle cycle show no badge rather than guessing.

### Distro-specific notes

- **Raspberry Pi OS** tracks [Debian LTS](https://www.raspberrypi.com/for-industry/software-support/) support dates.
- **SLES** service packs are tracked individually per service-pack cycle.
- **CentOS 9** maps to CentOS Stream 9 from the bundled snapshot rather than the retired CentOS Linux feed.

## Privacy and offline operation

- LabWarden ships with an embedded [endoflife.date](https://endoflife.date/) snapshot compiled into the binary (`server/internal/eol/data/endoflife.json`) and retains any newer cached dates in SQLite.
- Every **Monday at 04:00** in `TZ`, the server fetches fresh lifecycle dates over HTTPS from `https://endoflife.date/api/v1/products/` for a fixed list of products:
  - **No host names, OS versions, or inventory leave your network.**
  - Redirects are refused; responses are capped at 16 MiB and 20 seconds.
  - A failed refresh logs a warning and keeps the previously cached data intact.
- Set `LABWARDEN_EOL_CHECK=false` for air-gapped deployments. Local EOL evaluation continues working using the embedded snapshot and cached dates.
- Maintainers can refresh the bundled snapshot with `scripts/gen-eol.sh`.

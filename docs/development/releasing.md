# Releasing

LabWarden uses [release-please](https://github.com/googleapis/release-please) and GitHub Actions to cut versioned multi-arch releases with signed SLSA build provenance attestations.

## Branching & conventional commits

Never commit or push directly to `main`. All changes reach `main` via pull requests merged with merge commits, and every commit type counts toward the next release version:

| Commit type | Triggers release? | Use when |
|---|---|---|
| `feat:` | Yes (minor pre-1.0) | Users can do or see something new (page, card, setting, API endpoint, agent capability) |
| `fix:` | Yes (patch) | Broken behavior, security fix, shipped dependency update (`fix(deps)`), wrong UI copy |
| `perf:` | Yes (patch) | Same behavior, measurably faster or cheaper |
| `feat!:` / `fix!:` / `BREAKING CHANGE:` | Yes (minor pre-1.0) | Upgrade requires user action (agent API change, Compose change, re-enrollment, manual migration) |
| `docs:`, `test:`, `ci:`, `chore:`, `refactor:` | **No** | No user-facing change to shipped images |

When unsure between `feat` and `fix`, choose `fix`. To override the calculated version on an open release PR, add a commit containing `Release-As: X.Y.Z`.

## Automated release pipeline

1. **Release PR (`.github/workflows/release-please.yml`):** Every push to `main` updates one open PR (`chore: release X.Y.Z`) with the computed version, `CHANGELOG.md` entry, and updated `AGENT_VERSION` in `agent/labwarden-agent.sh`.
2. **Tag & image build (`.github/workflows/release.yml`):** Merging the release PR creates tag `vX.Y.Z` and a draft GitHub Release, then dispatches `release.yml` on the tag:
   - Runs `scripts/test.sh`.
   - Builds and pushes multi-arch (`linux/amd64`, `linux/arm64`) `ghcr.io/coronas2k/labwarden-agent` first, tagged `X.Y.Z`, `X.Y`, and `latest`, with SBOM and signed provenance attestation (`actions/attest`).
   - Builds and pushes `ghcr.io/coronas2k/labwarden` with `AGENT_IMAGE` embedded so the release's UI snippets always reference its own agent tag and index digest.
   - Prepends both `tag@sha256:<index-digest>` references and `gh attestation verify` commands to the GitHub Release notes and publishes the release.
3. **Follow-up pin PR (`pin-pr` job in `release.yml`):** For the newest stable tag, `release.yml` automatically opens `chore: pin vX.Y.Z images by tag and index digest`, updating:
   - `docker-compose.yml` (dashboard image)
   - `README.md`, `docs/setup/agent-docker.md`, and `web/src/lib/agent.ts` (agent image)
   - Review and merge this PR like any other PR.

## Tooling pins & Dependabot

- **Pinned by tag and multi-arch index digest:** Dockerfiles, `scripts/go.sh` (must match `Dockerfile`'s Go stage — CI enforces this), `docker-compose.yml`, `docker-compose.dev.yml`, `scripts/docs.sh`, and agent snippets.
- **Bumped together by hand:** `GRYPE_VERSION` and `SYFT_VERSION` (along with Syft's pinned SHA-256 checksums in `agent/install.sh`).
- **Weekly Dependabot PRs (`.github/dependabot.yml`):** Grouped updates for GitHub Actions (`ci:`), Docker base images (`fix(deps):`), Docker Compose (`chore:`), Go modules (`fix(deps):`), `web/` npm (`fix(deps):` / `chore:`), and `docs/` npm (`docs:`). Never auto-merged; `testbed/` is excluded by design.

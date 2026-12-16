---
layout: home

hero:
  name: LabWarden
  text: Homelab vulnerability visibility, without the bloat.
  tagline: Push-only Syft agents on your VMs and Docker hosts send SBOMs to one central server running Grype. Track CVEs, CISA KEV, package inventory, image drift, and OS end of life in one dashboard.
  actions:
    - theme: brand
      text: Quick Start
      link: /getting-started/quick-start
    - theme: alt
      text: Setup Guides
      link: /setup/
    - theme: alt
      text: Security Architecture
      link: /security-architecture

features:
  - title: One Vulnerability DB
    details: Only the server holds the Grype database and updates it nightly, automatically re-matching every stored SBOM. Agents need only Syft and no internet access.
  - title: Push-Only Agents
    details: Agents on Linux VMs (systemd/cron) and Docker hosts (via a read-only socket proxy) enroll once and push SBOMs. The server never connects back to your hosts.
  - title: Remediation-First Views
    details: Pivot findings by CVE, remediation package, host, or file path. Prioritize CISA KEV and fixable issues, apply scoped or expiring triage rules, and inspect per-scan diffs.
  - title: Fleet Package Inventory & SBOM Export
    details: Search every installed package across your live hosts — even those without current CVEs — and stream raw Syft JSON SBOMs per target from the admin UI.
  - title: Image Updates & OS End of Life
    details: Compare running Docker images against their registries without burning Docker Hub pull limits, and flag VMs or base images approaching OS end of life.
  - title: Alerts, API & Prometheus Metrics
    details: Send coalesced webhook alerts and daily or weekly digests, automate queries with scoped read-only API tokens (vxr_), and scrape low-cardinality Prometheus metrics.
---

<div class="lw-screenshot">
  <img
    class="lw-only-light"
    src="./images/overview-light.png"
    alt="LabWarden Overview dashboard in light mode showing critical and high counts, CISA KEV, findings trend, and riskiest hosts"
  />
  <img
    class="lw-only-dark"
    src="./images/overview-dark.png"
    alt="LabWarden Overview dashboard in dark mode showing critical and high counts, CISA KEV, findings trend, and riskiest hosts"
  />
</div>

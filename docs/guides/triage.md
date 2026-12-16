# Triage & Risk Management

Not every vulnerability reported by a scanner requires immediate patching — a vulnerable code path may not be reachable in your homelab, or you may be waiting on an upstream image rebuild. LabWarden's triage rules let you document decisions, suppress noise in alerts and default views, and automatically resurface exceptions when they expire.

## Triage statuses

| Status | Meaning | Included in open counts? | Triggers finding alerts? |
|---|---|---|---|
| `open` | Default state for new findings | Yes | Yes |
| `acknowledged` | Reviewed and tracked; still represents active risk | Yes | Yes (already seen; new occurrences still alert) |
| `ignored` | Accepted risk for this scope | No | No |
| `false_positive` | Scanner match does not apply in practice | No | No |

## Scoping a decision

Every triage rule targets one vulnerability ID (CVE or GHSA) and applies to one of four scopes, from broadest to narrowest:

1. **Global** (`global`) — applies across your entire fleet.
2. **Group** (`group`) — applies only to hosts in a specific host group (for example `lab` vs `prod`).
3. **Host** (`host`) — applies to all targets on one host.
4. **Target** (`target`) — applies only to one scan target (such as a single container image or filesystem path).

When multiple rules match a finding, the most specific active rule wins.

## Expiring exceptions

Attach an optional **expiry date** (`YYYY-MM-DD`, evaluated in UTC) when creating a rule. Once the date passes:

- The rule stops suppressing the finding automatically.
- The finding returns to active status; expired rules remain visible in the audit trail for 30 days before being pruned automatically.
- You can filter rules expiring soon or already expired in the triage exceptions view (or via `GET /api/v1/triage?expired=soon` / `?expired=true`).

## Working through findings efficiently

1. **Start with CISA KEV and Critical/High fixable findings.** On **Overview** or **Vulnerabilities**, filter by `KEV` and `Fix available` first. The orange diamond marks known-exploited vulnerabilities.
2. **Use the By-Package view for remediation.** Switch **Vulnerabilities** to **By package** to group findings by package name and fixed version so one upgrade resolves multiple CVEs at once.
3. **Bulk triage related CVEs.** Select multiple rows in **Vulnerabilities** to apply one status, scope, note, and expiry date in a single action.
4. **Review scan diffs.** Open **Scans** and inspect per-scan diffs to verify that newly patched packages actually cleared the expected findings.

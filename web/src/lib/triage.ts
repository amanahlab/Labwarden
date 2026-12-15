import type { TriageRule, TriageScopeKind, TriageStatus } from "@/lib/api"

export const TRIAGE_HELP: Record<TriageStatus, string> = {
  open: "Needs attention. Counted in all totals.",
  acknowledged: "Known and being worked on. Still counted as active.",
  ignored: "Accepted risk. Hidden from active totals.",
  false_positive: "Not applicable. Hidden from active totals.",
}

export const SCOPE_LABELS: Record<TriageScopeKind, string> = {
  global: "Global",
  group: "Group",
  host: "Host",
  target: "Target",
}

export const SCOPE_FILTER_OPTIONS: [string, string][] = [
  ["global", "Global"],
  ["group", "Group"],
  ["host", "Host"],
  ["target", "Target"],
]

export const EXPIRY_FILTER_OPTIONS: [string, string][] = [
  ["false", "Active"],
  ["soon", "Expiring in 7d"],
  ["true", "Expired"],
]

export const TRIAGE_STATUS_FILTER_OPTIONS: [string, string][] = [
  ["all", "All statuses"],
  ["open", "Open"],
  ["acknowledged", "Acknowledged"],
  ["ignored", "Ignored"],
  ["false_positive", "False positive"],
]

export const EXPIRY_OPTIONS: [string, string][] = [
  ["", "Never"],
  ["7", "7 days"],
  ["30", "30 days"],
  ["90", "90 days"],
  ["custom", "Custom date"],
]

export const DAY_MS = 86_400_000

// Convert an expiry preset ("", "7", "30", "90", "custom") + optional YYYY-MM-DD
// date into a UTC RFC3339 timestamp, or "" when no expiration is set.
export function expiryToISO(preset: string, customDate: string): string {
  if (!preset) return ""
  if (preset === "custom") {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(customDate)) return ""
    const [y, m, d] = customDate.split("-").map(Number)
    const dt = new Date(Date.UTC(y, m - 1, d))
    if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) return ""
    return `${customDate}T23:59:59Z`
  }
  const days = Number(preset)
  if (!Number.isFinite(days) || days <= 0) return ""
  return new Date(Date.now() + days * DAY_MS).toISOString()
}

// Convert a stored RFC3339 expiration timestamp back into form state.
export function expiryStateFromISO(expiresAt?: string): { preset: string; customDate: string } {
  if (!expiresAt) return { preset: "", customDate: "" }
  const t = Date.parse(expiresAt)
  if (Number.isNaN(t)) return { preset: "", customDate: "" }
  return { preset: "custom", customDate: new Date(t).toISOString().slice(0, 10) }
}

export function todayUTCDate(): string {
  return new Date().toISOString().slice(0, 10)
}

export function expirySummary(preset: string, customDate: string): string {
  if (!preset) return ""
  if (preset === "custom") return customDate ? `until ${customDate}` : ""
  return `${preset}d`
}

export type ExpiryStatus =
  | { kind: "never" }
  | { kind: "expired" }
  | { kind: "soon"; label: string }
  | { kind: "active"; label: string }

export function describeExpiry(expiresAt?: string, expired?: boolean): ExpiryStatus {
  if (!expiresAt) return { kind: "never" }
  const t = Date.parse(expiresAt)
  if (Boolean(expired) || (Number.isFinite(t) && t <= Date.now())) return { kind: "expired" }
  const diffMs = Number.isFinite(t) ? Math.max(0, t - Date.now()) : 0
  const label = diffMs < DAY_MS ? `in ${Math.max(1, Math.ceil(diffMs / 3_600_000))}h` : `in ${Math.ceil(diffMs / DAY_MS)}d`
  return diffMs <= 7 * DAY_MS ? { kind: "soon", label } : { kind: "active", label }
}

export interface TriageScopePayload {
  scope: TriageScopeKind
  host_id?: number
  target_id?: number
  group?: string
}

export function encodeScope(rule: Pick<TriageRule, "scope" | "group" | "host_id" | "target_id">): string {
  switch (rule.scope) {
    case "group":
      return `group:${rule.group}`
    case "host":
      return `host:${rule.host_id}`
    case "target":
      return `target:${rule.target_id}`
    default:
      return "global"
  }
}

export function decodeScope(value: string): TriageScopePayload {
  if (value.startsWith("group:")) return { scope: "group", group: value.slice(6) }
  if (value.startsWith("host:")) return { scope: "host", host_id: Number(value.slice(5)) }
  if (value.startsWith("target:")) return { scope: "target", target_id: Number(value.slice(7)) }
  return { scope: "global" }
}

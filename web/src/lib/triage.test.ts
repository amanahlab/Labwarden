import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import {
  DAY_MS,
  decodeScope,
  describeExpiry,
  encodeScope,
  expiryStateFromISO,
  expirySummary,
  expiryToISO,
  todayUTCDate,
} from "@/lib/triage"

const NOW_ISO = "2026-06-15T12:00:00.000Z"
const NOW_MS = Date.parse(NOW_ISO)

describe("triage expiry helpers", () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(NOW_MS)
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it("converts presets and custom dates in expiryToISO", () => {
    expect(expiryToISO("", "")).toBe("")
    expect(expiryToISO("7", "")).toBe(new Date(NOW_MS + 7 * DAY_MS).toISOString())
    expect(expiryToISO("30", "")).toBe(new Date(NOW_MS + 30 * DAY_MS).toISOString())
    expect(expiryToISO("0", "")).toBe("")
    expect(expiryToISO("-7", "")).toBe("")
    expect(expiryToISO("abc", "")).toBe("")
    expect(expiryToISO("custom", "2026-07-01")).toBe("2026-07-01T23:59:59Z")
    expect(expiryToISO("custom", "2028-02-29")).toBe("2028-02-29T23:59:59Z")
    expect(expiryToISO("custom", "2026-02-29")).toBe("")
    expect(expiryToISO("custom", "2026-04-31")).toBe("")
    expect(expiryToISO("custom", "07/01/2026")).toBe("")
    expect(expiryToISO("custom", "2026-99-99")).toBe("")
    expect(expiryToISO("custom", "")).toBe("")
  })

  it("restores form state in expiryStateFromISO", () => {
    expect(expiryStateFromISO(undefined)).toEqual({ preset: "", customDate: "" })
    expect(expiryStateFromISO("")).toEqual({ preset: "", customDate: "" })
    expect(expiryStateFromISO("not-a-date")).toEqual({ preset: "", customDate: "" })
    expect(expiryStateFromISO("2026-07-01T23:59:59Z")).toEqual({
      preset: "custom",
      customDate: "2026-07-01",
    })
  })

  it("formats todayUTCDate using UTC calendar date", () => {
    expect(todayUTCDate()).toBe("2026-06-15")
  })

  it("summarizes preset and custom expiries", () => {
    expect(expirySummary("", "")).toBe("")
    expect(expirySummary("30", "")).toBe("30d")
    expect(expirySummary("custom", "")).toBe("")
    expect(expirySummary("custom", "2026-07-01")).toBe("until 2026-07-01")
  })

  it("classifies expiry status across never, expired, soon, and active boundaries", () => {
    expect(describeExpiry(undefined)).toEqual({ kind: "never" })
    expect(describeExpiry("")).toEqual({ kind: "never" })
    expect(describeExpiry("2026-07-01T00:00:00Z", true)).toEqual({ kind: "expired" })
    expect(describeExpiry(NOW_ISO)).toEqual({ kind: "expired" })
    expect(describeExpiry(new Date(NOW_MS - 1000).toISOString())).toEqual({ kind: "expired" })

    // Sub-day durations show hours (minimum 1h) and are "soon".
    expect(describeExpiry(new Date(NOW_MS + 10 * 60_000).toISOString())).toEqual({
      kind: "soon",
      label: "in 1h",
    })
    expect(describeExpiry(new Date(NOW_MS + 5 * 3_600_000).toISOString())).toEqual({
      kind: "soon",
      label: "in 5h",
    })

    // 7 days inclusive is "soon"; beyond 7 days is "active".
    expect(describeExpiry(new Date(NOW_MS + 7 * DAY_MS).toISOString())).toEqual({
      kind: "soon",
      label: "in 7d",
    })
    expect(describeExpiry(new Date(NOW_MS + 7 * DAY_MS + 1000).toISOString())).toEqual({
      kind: "active",
      label: "in 8d",
    })
    expect(describeExpiry("not-a-date")).toEqual({
      kind: "soon",
      label: "in 1h",
    })
  })
})

describe("triage scope encoding", () => {
  it("round-trips global, group, host, and target scopes", () => {
    expect(encodeScope({ scope: "global", group: "", host_id: 0, target_id: 0 })).toBe("global")
    expect(encodeScope({ scope: "group", group: "prod", host_id: 0, target_id: 0 })).toBe("group:prod")
    expect(encodeScope({ scope: "host", group: "", host_id: 42, target_id: 0 })).toBe("host:42")
    expect(encodeScope({ scope: "target", group: "", host_id: 42, target_id: 99 })).toBe("target:99")

    expect(decodeScope("global")).toEqual({ scope: "global" })
    expect(decodeScope("group:prod")).toEqual({ scope: "group", group: "prod" })
    expect(decodeScope("host:42")).toEqual({ scope: "host", host_id: 42 })
    expect(decodeScope("target:99")).toEqual({ scope: "target", target_id: 99 })
    expect(decodeScope("unknown")).toEqual({ scope: "global" })
  })
})

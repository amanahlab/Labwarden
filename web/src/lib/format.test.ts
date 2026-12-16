import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { ago, dateTime, duration, interval, num, pct, shortDate, splitList, statusLabel } from "@/lib/format"

const NOW_ISO = "2026-06-15T12:00:00.000Z"
const NOW_MS = Date.parse(NOW_ISO)

describe("ago", () => {
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" })

  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(NOW_MS)
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it("handles missing and unparseable values", () => {
    expect(ago(undefined)).toBe("never")
    expect(ago("")).toBe("never")
    expect(ago("not-a-date")).toBe("not-a-date")
  })

  it("formats relative seconds, minutes, hours, days, and falls back after 45 days", () => {
    expect(ago(new Date(NOW_MS - 30_000).toISOString())).toBe(rtf.format(-30, "second"))
    expect(ago(new Date(NOW_MS + 30_000).toISOString())).toBe(rtf.format(30, "second"))
    expect(ago(new Date(NOW_MS - 5 * 60_000).toISOString())).toBe(rtf.format(-5, "minute"))
    expect(ago(new Date(NOW_MS - 3 * 3_600_000).toISOString())).toBe(rtf.format(-3, "hour"))
    expect(ago(new Date(NOW_MS - 10 * 86_400_000).toISOString())).toBe(rtf.format(-10, "day"))

    const old = new Date(NOW_MS - 60 * 86_400_000)
    expect(ago(old.toISOString())).toBe(old.toLocaleDateString())
  })
})

describe("date and numeric formatters", () => {
  it("formats dateTime and shortDate with safe fallbacks", () => {
    expect(dateTime(undefined)).toBe("—")
    expect(dateTime("")).toBe("—")
    expect(dateTime("bad")).toBe("bad")
    expect(dateTime(NOW_ISO)).toBe(new Date(NOW_MS).toLocaleString())

    expect(shortDate("bad")).toBe("bad")
    expect(shortDate("2026-02-29")).toBe("2026-02-29")
    const wantJune15 = new Date(Date.UTC(2026, 5, 15)).toLocaleDateString(undefined, {
      month: "short",
      day: "numeric",
      timeZone: "UTC",
    })
    const wantJan1 = new Date(Date.UTC(2026, 0, 1)).toLocaleDateString(undefined, {
      month: "short",
      day: "numeric",
      timeZone: "UTC",
    })
    expect(shortDate("2026-06-15")).toBe(wantJune15)
    expect(shortDate("2026-06-15")).toContain("15")
    expect(shortDate("2026-01-01")).toBe(wantJan1)
    expect(shortDate("2026-01-01")).toMatch(/\b1\b/)
    expect(shortDate(NOW_ISO)).toBe(new Date(NOW_MS).toLocaleDateString(undefined, { month: "short", day: "numeric" }))
  })

  it("formats numbers and percentages", () => {
    const nf = new Intl.NumberFormat()
    expect(num(undefined)).toBe("0")
    expect(num(12345)).toBe(nf.format(12345))

    expect(pct(undefined)).toBe("—")
    expect(pct(0)).toBe("—")
    expect(pct(0.1234)).toBe("12.3%")
    expect(pct(0.1234, 2)).toBe("12.34%")
  })

  it("formats durations from milliseconds", () => {
    expect(duration(undefined)).toBe("—")
    expect(duration(0)).toBe("—")
    expect(duration(45_200)).toBe("45s")
    expect(duration(125_000)).toBe("2m 5s")
    expect(duration(5_400_000)).toBe("1h 30m")
  })

  it("formats scan intervals from seconds", () => {
    expect(interval(undefined)).toBe("—")
    expect(interval(0)).toBe("—")
    expect(interval(30)).toBe("30s")
    expect(interval(86_400)).toBe("1d")
    expect(interval(21_600)).toBe("6h")
    expect(interval(900)).toBe("15m")
    expect(interval(150)).toBe("2m 30s")
    expect(interval(5_430)).toBe("91m")
  })
})

describe("statusLabel and splitList", () => {
  it("formats triage status labels", () => {
    expect(statusLabel("open")).toBe("Open")
    expect(statusLabel("false_positive")).toBe("False positive")
    expect(statusLabel("not_found")).toBe("Not found")
  })

  it("splits JSON arrays and comma/whitespace lists", () => {
    expect(splitList(undefined)).toEqual([])
    expect(splitList("")).toEqual([])
    expect(splitList('["CVE-1", "", "CVE-2"]')).toEqual(["CVE-1", "CVE-2"])
    expect(splitList("openssl, curl  zlib")).toEqual(["openssl", "curl", "zlib"])
    expect(splitList("[not-json")).toEqual(["[not-json"])
  })
})

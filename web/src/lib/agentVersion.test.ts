import { describe, expect, it } from "vitest"
import { agentOutdated, agentUpdateHint } from "@/lib/agentVersion"

describe("agentOutdated", () => {
  it("returns false for missing, server, or unparseable versions", () => {
    expect(agentOutdated(undefined, "0.5.0")).toBe(false)
    expect(agentOutdated("", "0.5.0")).toBe(false)
    expect(agentOutdated("server", "0.5.0")).toBe(false)
    expect(agentOutdated("0.4.0", undefined)).toBe(false)
    expect(agentOutdated("dev", "0.5.0")).toBe(false)
    expect(agentOutdated("0.4.0", "dev")).toBe(false)
    expect(agentOutdated("1.2", "1.2.3")).toBe(false)
  })

  it("marks legacy 3.x agents as outdated compared to 0.x/1.x/2.x releases", () => {
    expect(agentOutdated("3.0.0", "0.4.0")).toBe(true)
    expect(agentOutdated("v3.2.1", "0.5.0")).toBe(true)
    expect(agentOutdated("3.9.0", "2.9.9")).toBe(true)
  })

  it("compares semantic versions across major, minor, and patch", () => {
    expect(agentOutdated("0.4.9", "0.5.0")).toBe(true)
    expect(agentOutdated("0.5.0", "0.5.1")).toBe(true)
    expect(agentOutdated("1.9.9", "2.0.0")).toBe(true)
    expect(agentOutdated("0.5.0", "0.5.0")).toBe(false)
    expect(agentOutdated("0.5.1", "0.5.0")).toBe(false)
    expect(agentOutdated("1.0.0", "0.5.0")).toBe(false)
    expect(agentOutdated("3.1.0", "3.2.0")).toBe(true)
    expect(agentOutdated("3.2.0", "3.1.0")).toBe(false)
  })

  it("handles leading v prefix, whitespace, and prerelease suffixes", () => {
    expect(agentOutdated("  v0.4.0-rc1  ", "v0.5.0")).toBe(true)
    expect(agentOutdated("v0.5.0-rc1", "0.5.0")).toBe(false)
    expect(agentOutdated("v0.5.0", "0.5.0-rc1")).toBe(false)
  })
})

describe("agentUpdateHint", () => {
  it("gives Docker pull instructions for docker hosts and installer instructions otherwise", () => {
    expect(agentUpdateHint("docker")).toContain("Pull the current agent image")
    expect(agentUpdateHint("vm")).toContain("Re-run the installer")
    expect(agentUpdateHint("host")).toContain("Re-run the installer")
  })
})

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { TTL_OPTIONS, agentImage, agentSnippets, agentUpdateSnippet } from "@/lib/agent"

describe("agent snippets", () => {
  beforeEach(() => {
    vi.stubGlobal("window", { location: { origin: "https://labwarden.example" } })
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it("pins agentImage by tag and sha256 digest and defines TTL options", () => {
    expect(agentImage).toMatch(/^ghcr\.io\/(amanahlab|coronas2k)\/labwarden-agent:[^@]+@sha256:[0-9a-f]{64}$/)
    expect(TTL_OPTIONS.map(([v]) => v)).toEqual(["1", "24", "168", "0"])
  })

  it("builds agentUpdateSnippet with placeholder or provided sha256", () => {
    const placeholder = agentUpdateSnippet()
    expect(placeholder).toContain("curl -fsSL -o lw-install.sh https://labwarden.example/install.sh")
    expect(placeholder).toContain('echo "<sha256>  lw-install.sh" | sha256sum -c')
    expect(placeholder).toContain("sudo sh lw-install.sh")

    const withHash = agentUpdateSnippet("deadbeef")
    expect(withHash).toContain('echo "deadbeef  lw-install.sh" | sha256sum -c')
  })

  it("falls back to placeholders when sha256 and token are omitted", () => {
    const s = agentSnippets({})
    expect(s.vm).toContain("<sha256>")
    expect(s.vm).toContain("LABWARDEN_URL=https://labwarden.example LABWARDEN_TOKEN=<token>")
    expect(s.docker).toContain("-e LABWARDEN_URL=https://labwarden.example -e LABWARDEN_TOKEN=<token>")
    expect(s.compose).toContain("LABWARDEN_URL: https://labwarden.example")
    expect(s.compose).toContain("LABWARDEN_TOKEN: <token>")
  })

  it("interpolates sha256 and token and keeps container hardening flags", () => {
    const s = agentSnippets({ sha256: "abc123", token: "vxe_placeholder_token" })

    expect(s.vm).toContain('echo "abc123  lw-install.sh" | sha256sum -c')
    expect(s.vm).toContain("LABWARDEN_TOKEN=vxe_placeholder_token")

    expect(s.docker).toContain("--read-only")
    expect(s.docker).toContain("--tmpfs /tmp")
    expect(s.docker).toContain("--cap-drop ALL --cap-add DAC_OVERRIDE")
    expect(s.docker).toContain("--security-opt no-new-privileges:true")
    expect(s.docker).toContain("/var/run/docker.sock:/var/run/docker.sock:ro")
    expect(s.docker).toContain(agentImage)
    expect(s.docker).toContain("LABWARDEN_TOKEN=vxe_placeholder_token")

    expect(s.compose).toContain("tecnativa/docker-socket-proxy:lts@sha256:")
    expect(s.compose).toContain('POST: "0"')
    expect(s.compose).toContain("read_only: true")
    expect(s.compose).toContain("cap_drop: [ALL]")
    expect(s.compose).toContain("security_opt: [no-new-privileges:true]")
    expect(s.compose).toContain("LABWARDEN_DOCKER_URL: tcp://docker-proxy:2375")
    expect(s.compose).toContain("LABWARDEN_TOKEN: vxe_placeholder_token")
  })
})

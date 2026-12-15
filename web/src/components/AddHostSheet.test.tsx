import { act, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, describe, expect, it, vi } from "vitest"
import { api, type AgentCredential, type SystemInfo, type Token } from "@/lib/api"
import { AddHostSheet } from "@/components/AddHostSheet"
import { renderWithProviders } from "@/test/render"

describe("AddHostSheet", () => {
  afterEach(() => {
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it("stays closed when ?sheet=add-host is not in the URL", () => {
    vi.spyOn(api, "get").mockResolvedValue([])
    renderWithProviders(<AddHostSheet />, { initialEntries: ["/hosts"] })
    expect(screen.queryByText("Add a host")).not.toBeInTheDocument()
  })

  it("walks through Kind, Token creation, and Install with newly enrolled host detection", async () => {
    const user = userEvent.setup()
    let credsCalls = 0
    vi.spyOn(api, "get").mockImplementation((path) => {
      if (path === "/system") {
        return Promise.resolve({ install_sha256: "abc123sha", agent_version: "0.5.0" } as SystemInfo)
      }
      if (path === "/agent-credentials") {
        credsCalls++
        if (credsCalls === 1) {
          return Promise.resolve([
            { id: 1, host: "existing-vm", prefix: "vxa_1111", created_at: "", last_used: "", last_ip: "", enrolled_by: "old" },
          ] as AgentCredential[])
        }
        return Promise.resolve([
          { id: 1, host: "existing-vm", prefix: "vxa_1111", created_at: "", last_used: "", last_ip: "", enrolled_by: "old" },
          { id: 2, host: "docker-01", prefix: "vxa_2222", created_at: "", last_used: "", last_ip: "", enrolled_by: "docker-01" },
        ] as AgentCredential[])
      }
      return Promise.resolve([])
    })
    const postSpy = vi.spyOn(api, "post").mockResolvedValue({
      token: { id: 10, name: "docker-01" } as Token,
      value: "vxe_test_enroll_placeholder",
    })

    renderWithProviders(<AddHostSheet />, { initialEntries: ["/hosts?sheet=add-host"] })

    expect(await screen.findByText("Add a host")).toBeInTheDocument()

    // Step 0: switch from VM to Docker host.
    await user.click(screen.getByText("Docker host"))
    await user.click(screen.getByRole("button", { name: /next/i }))

    // Step 1: Create token disabled until name is provided.
    const createBtn = screen.getByRole("button", { name: "Create token" })
    expect(createBtn).toBeDisabled()
    await user.type(screen.getByLabelText(/token name/i), "  docker-01  ")
    expect(createBtn).toBeEnabled()
    await user.click(createBtn)

    await waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith("/tokens", { name: "docker-01", ttl_hours: 24, max_uses: 1 })
    })
    expect(await screen.findByRole("textbox", { name: "Enrollment token" })).toHaveValue("vxe_test_enroll_placeholder")

    // Step 2: Install snippet carries the created token and detects newly enrolled host.
    await user.click(screen.getByRole("button", { name: /next/i }))
    expect(screen.getByText(/LABWARDEN_TOKEN=vxe_test_enroll_placeholder/)).toBeInTheDocument()
    expect(screen.getByText(/--read-only/)).toBeInTheDocument()

    const status = await screen.findByRole("status")
    await waitFor(() => {
      expect(status).toHaveTextContent(/docker-01 enrolled/i)
    })
    expect(screen.getByRole("link", { name: "Show host" })).toHaveAttribute("href", "/hosts?q=docker-01")

    await user.click(screen.getByRole("button", { name: "Done" }))
    await waitFor(() => {
      expect(screen.getByRole("dialog")).toHaveAttribute("data-state", "closed")
    })
  })

  it("supports skipping token creation and shows waiting status when no host has enrolled yet", async () => {
    const user = userEvent.setup()
    vi.spyOn(api, "get").mockImplementation((path) => {
      if (path === "/system") return Promise.resolve({ install_sha256: "abc123sha" } as SystemInfo)
      return Promise.resolve([])
    })

    renderWithProviders(<AddHostSheet />, { initialEntries: ["/hosts?sheet=add-host"] })
    expect(await screen.findByText("Add a host")).toBeInTheDocument()

    await user.click(screen.getByText("Docker Compose"))
    await user.click(screen.getByRole("button", { name: /next/i }))
    await user.click(screen.getByRole("button", { name: "Skip this step" }))

    expect(screen.getByText(/with your enrollment token/i)).toBeInTheDocument()
    expect(screen.getByText(/docker-socket-proxy/)).toBeInTheDocument()
    expect(screen.getByRole("status")).toHaveTextContent(/Waiting for the host to enroll/i)
  })

  it("polls /agent-credentials every 5s on the Install step and pauses when stepping back", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
    const initialCreds: AgentCredential[] = [
      { id: 1, host: "existing-vm", prefix: "vxa_1111", created_at: "", last_used: "", last_ip: "", enrolled_by: "old" },
    ]
    const enrolledCreds: AgentCredential[] = [
      ...initialCreds,
      { id: 2, host: "polled-host", prefix: "vxa_3333", created_at: "", last_used: "", last_ip: "", enrolled_by: "tok" },
    ]
    let credsCalls = 0
    vi.spyOn(api, "get").mockImplementation((path) => {
      if (path === "/system") return Promise.resolve({ install_sha256: "abc123sha" } as SystemInfo)
      if (path === "/agent-credentials") {
        credsCalls++
        // Call 1 = before snapshot; Call 2 = initial step-2 fetch (still unchanged); Call 3+ = polled enrollment.
        return Promise.resolve(credsCalls <= 2 ? initialCreds : enrolledCreds)
      }
      return Promise.resolve([])
    })

    renderWithProviders(<AddHostSheet />, { initialEntries: ["/hosts?sheet=add-host"] })
    expect(await screen.findByText("Add a host")).toBeInTheDocument()

    await user.click(screen.getByRole("button", { name: /next/i }))
    await user.click(screen.getByRole("button", { name: "Skip this step" }))

    const status = await screen.findByRole("status")
    expect(status).toHaveTextContent(/Waiting for the host to enroll/i)
    expect(credsCalls).toBe(2)

    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000)
    })

    await waitFor(() => {
      expect(status).toHaveTextContent(/polled-host enrolled/i)
    })
    expect(credsCalls).toBeGreaterThanOrEqual(3)

    await user.click(screen.getByRole("button", { name: /back/i }))
    const callsAfterBack = credsCalls
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15_000)
    })
    expect(credsCalls).toBe(callsAfterBack)
  })
})

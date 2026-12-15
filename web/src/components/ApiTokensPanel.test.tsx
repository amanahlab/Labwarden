import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, describe, expect, it, vi } from "vitest"
import { ApiError, api, type APIToken } from "@/lib/api"
import { ApiTokensPanel } from "@/components/ApiTokensPanel"
import { toaster } from "@/components/ui/toaster"
import { renderWithProviders } from "@/test/render"

function makeToken(overrides: Partial<APIToken> = {}): APIToken {
  return {
    id: 1,
    name: "Homepage",
    prefix: "vxr_abcd",
    created_at: "2026-06-01T00:00:00Z",
    last_used: "",
    last_ip: "",
    expires_at: "",
    revoked_at: "",
    ...overrides,
  }
}

describe("ApiTokensPanel", () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it("renders empty state and error box when listing tokens", async () => {
    vi.spyOn(api, "get").mockResolvedValueOnce([])
    renderWithProviders(<ApiTokensPanel />)
    expect(await screen.findByText("No API tokens")).toBeInTheDocument()

    vi.spyOn(api, "get").mockRejectedValueOnce(new ApiError(500, "database locked"))
    renderWithProviders(<ApiTokensPanel />)
    expect(await screen.findByText("database locked")).toBeInTheDocument()
  })

  it("shows active, expired, and revoked states and hides revoke action for revoked tokens", async () => {
    vi.spyOn(api, "get").mockResolvedValue([
      makeToken({ id: 1, name: "active-tok", prefix: "vxr_1111", last_ip: "10.0.0.5" }),
      makeToken({ id: 2, name: "expired-tok", prefix: "vxr_2222", expires_at: "2020-01-01T00:00:00Z" }),
      makeToken({ id: 3, name: "revoked-tok", prefix: "vxr_3333", revoked_at: "2026-06-10T00:00:00Z" }),
    ])

    renderWithProviders(<ApiTokensPanel />)

    expect(await screen.findByText("active-tok")).toBeInTheDocument()
    expect(screen.getByText("active")).toBeInTheDocument()
    expect(screen.getByText("expired")).toBeInTheDocument()
    expect(screen.getByText("revoked")).toBeInTheDocument()
    expect(screen.getByText("10.0.0.5")).toBeInTheDocument()

    expect(screen.getByRole("button", { name: "Revoke active-tok" })).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Revoke expired-tok" })).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Revoke revoked-tok" })).not.toBeInTheDocument()
  })

  it("creates a token, reveals its one-time plaintext value, and clears it on Done", async () => {
    const user = userEvent.setup()
    vi.spyOn(api, "get").mockResolvedValue([])
    const postSpy = vi.spyOn(api, "post").mockResolvedValue({
      token: makeToken({ id: 9, name: "Grafana" }),
      value: "vxr_test_plaintext_placeholder_value",
    })

    renderWithProviders(<ApiTokensPanel />)
    await screen.findByText("No API tokens")

    const createBtn = screen.getByRole("button", { name: /create/i })
    expect(createBtn).toBeDisabled()

    const nameInput = screen.getByRole("textbox", { name: "Token name" })
    await user.type(nameInput, "  Grafana  ")
    await user.selectOptions(screen.getByRole("combobox", { name: "Expiry" }), "168")
    expect(createBtn).toBeEnabled()

    await user.click(createBtn)

    await waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith("/api-tokens", { name: "Grafana", ttl_hours: 168 })
    })
    expect(nameInput).toHaveValue("")

    const tokenField = await screen.findByRole("textbox", { name: "API token value" })
    expect(tokenField).toHaveValue("vxr_test_plaintext_placeholder_value")
    expect(screen.getByText(/will not be shown again/i)).toBeInTheDocument()

    await user.click(screen.getByRole("button", { name: "Done" }))
    await waitFor(() => {
      expect(screen.getByRole("dialog")).toHaveAttribute("data-state", "closed")
    })
    expect(tokenField).toHaveValue("")
  })

  it("confirms revocation in an alertdialog before calling DELETE /api-tokens/:id", async () => {
    const user = userEvent.setup()
    vi.spyOn(api, "get").mockResolvedValue([makeToken({ id: 7, name: "ci-reader" })])
    const delSpy = vi.spyOn(api, "del").mockResolvedValue({ ok: true })
    const toastSpy = vi.spyOn(toaster, "create").mockImplementation(() => "")

    renderWithProviders(<ApiTokensPanel />)
    const trigger = await screen.findByRole("button", { name: "Revoke ci-reader" })

    // Cancel path does not revoke.
    await user.click(trigger)
    const dialog = await screen.findByRole("alertdialog")
    expect(within(dialog).getByText("Revoke ci-reader?")).toBeInTheDocument()
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }))
    expect(delSpy).not.toHaveBeenCalled()

    // Confirm path revokes and notifies.
    await user.click(trigger)
    const confirmDialog = await screen.findByRole("alertdialog")
    await user.click(within(confirmDialog).getByRole("button", { name: "Revoke" }))

    await waitFor(() => {
      expect(delSpy).toHaveBeenCalledWith("/api-tokens/7")
    })
    expect(toastSpy).toHaveBeenCalledWith(expect.objectContaining({ type: "success", title: "API token revoked" }))
  })
})

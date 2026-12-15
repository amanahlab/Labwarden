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

  it("creates a token, refreshes the list, reveals its one-time plaintext value, and clears it on Done", async () => {
    const user = userEvent.setup()
    let tokens: APIToken[] = []
    const getSpy = vi.spyOn(api, "get").mockImplementation(() => Promise.resolve([...tokens]))
    let resolvePost!: (v: { token: APIToken; value: string }) => void
    const postSpy = vi.spyOn(api, "post").mockImplementation(
      () =>
        new Promise((resolve) => {
          resolvePost = resolve
        }),
    )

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
      expect(postSpy).toHaveBeenCalledTimes(1)
    })
    expect(createBtn).toBeDisabled()
    await user.click(createBtn)
    expect(postSpy).toHaveBeenCalledTimes(1)

    const createdTok = makeToken({ id: 9, name: "Grafana", prefix: "vxr_9999" })
    tokens = [createdTok]
    resolvePost({ token: createdTok, value: "vxr_test_plaintext_placeholder_value" })

    await waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith("/api-tokens", { name: "Grafana", ttl_hours: 168 })
    })
    expect(nameInput).toHaveValue("")

    const tokenField = await screen.findByRole("textbox", { name: "API token value" })
    expect(tokenField).toHaveValue("vxr_test_plaintext_placeholder_value")
    expect(screen.getByText(/will not be shown again/i)).toBeInTheDocument()

    // Query invalidation refreshes the table with the newly created token.
    expect(await screen.findByText("Grafana")).toBeInTheDocument()
    expect(getSpy.mock.calls.length).toBeGreaterThanOrEqual(2)

    await user.click(screen.getByRole("button", { name: "Done" }))
    await waitFor(() => {
      expect(screen.getByRole("dialog")).toHaveAttribute("data-state", "closed")
    })
    expect(tokenField).toHaveValue("")
  })

  it("retains input and shows an error toast when token creation fails", async () => {
    const user = userEvent.setup()
    vi.spyOn(api, "get").mockResolvedValue([])
    vi.spyOn(api, "post").mockRejectedValueOnce(new ApiError(400, "duplicate name"))
    const toastSpy = vi.spyOn(toaster, "create").mockImplementation(() => "")

    renderWithProviders(<ApiTokensPanel />)
    await screen.findByText("No API tokens")

    const nameInput = screen.getByRole("textbox", { name: "Token name" })
    await user.type(nameInput, "Grafana")
    await user.click(screen.getByRole("button", { name: /create/i }))

    await waitFor(() => {
      expect(toastSpy).toHaveBeenCalledWith(
        expect.objectContaining({ type: "error", title: "Could not create API token", description: "duplicate name" }),
      )
    })
    expect(nameInput).toHaveValue("Grafana")
  })

  it("confirms revocation in an alertdialog, refreshes the list, and reports revocation errors", async () => {
    const user = userEvent.setup()
    let tokens: APIToken[] = [makeToken({ id: 7, name: "ci-reader" })]
    vi.spyOn(api, "get").mockImplementation(() => Promise.resolve([...tokens]))
    const delSpy = vi
      .spyOn(api, "del")
      .mockRejectedValueOnce(new ApiError(500, "revoke failed"))
      .mockImplementationOnce(() => {
        tokens = [makeToken({ id: 7, name: "ci-reader", revoked_at: "2026-06-15T00:00:00Z" })]
        return Promise.resolve({ ok: true })
      })
    const toastSpy = vi.spyOn(toaster, "create").mockImplementation(() => "")

    renderWithProviders(<ApiTokensPanel />)
    const trigger = await screen.findByRole("button", { name: "Revoke ci-reader" })

    // Cancel path does not revoke.
    await user.click(trigger)
    const dialog = await screen.findByRole("alertdialog")
    expect(within(dialog).getByText("Revoke ci-reader?")).toBeInTheDocument()
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }))
    expect(delSpy).not.toHaveBeenCalled()

    // Rejected revocation shows error toast and keeps token active.
    await user.click(trigger)
    const errDialog = await screen.findByRole("alertdialog")
    await user.click(within(errDialog).getByRole("button", { name: "Revoke" }))
    await waitFor(() => {
      expect(toastSpy).toHaveBeenCalledWith(
        expect.objectContaining({ type: "error", title: "Could not revoke API token", description: "revoke failed" }),
      )
    })
    expect(screen.getByText("active")).toBeInTheDocument()

    // Confirm path revokes, invalidates the list, and updates row state to revoked.
    await user.click(trigger)
    const confirmDialog = await screen.findByRole("alertdialog")
    await user.click(within(confirmDialog).getByRole("button", { name: "Revoke" }))

    await waitFor(() => {
      expect(delSpy).toHaveBeenCalledWith("/api-tokens/7")
    })
    expect(toastSpy).toHaveBeenCalledWith(expect.objectContaining({ type: "success", title: "API token revoked" }))
    expect(await screen.findByText("revoked")).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: "Revoke ci-reader" })).not.toBeInTheDocument()
  })
})

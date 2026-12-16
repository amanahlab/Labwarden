import { screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, describe, expect, it, vi } from "vitest"
import { ApiError, api } from "@/lib/api"
import { LoginPage } from "@/pages/Login"
import { createTestQueryClient, renderWithProviders } from "@/test/render"

describe("LoginPage", () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it("keeps Sign in disabled while password is empty and invalidates queries on successful login", async () => {
    const user = userEvent.setup()
    const postSpy = vi.spyOn(api, "post").mockResolvedValue({ ok: true })
    const getSpy = vi.spyOn(api, "get").mockResolvedValue({ authenticated: true, auth_enabled: true })
    const queryClient = createTestQueryClient()
    const invalidateSpy = vi.spyOn(queryClient, "invalidateQueries")

    renderWithProviders(<LoginPage />, { queryClient })

    const submit = screen.getByRole("button", { name: "Sign in" })
    expect(submit).toBeDisabled()

    await user.type(screen.getByLabelText(/admin password/i), "correct-horse-battery")
    expect(submit).toBeEnabled()

    await user.click(submit)

    await waitFor(() => {
      expect(invalidateSpy).toHaveBeenCalledTimes(1)
    })
    expect(postSpy).toHaveBeenCalledWith("/auth/login", { password: "correct-horse-battery" })
    expect(getSpy).toHaveBeenCalledWith("/auth/me")
  })

  it("warns when login succeeds but the browser drops the session cookie", async () => {
    const user = userEvent.setup()
    vi.spyOn(api, "post").mockResolvedValue({ ok: true })
    vi.spyOn(api, "get").mockResolvedValue({ authenticated: false, auth_enabled: true })
    const queryClient = createTestQueryClient()
    const invalidateSpy = vi.spyOn(queryClient, "invalidateQueries")

    renderWithProviders(<LoginPage />, { queryClient })

    await user.type(screen.getByLabelText(/admin password/i), "secret")
    await user.click(screen.getByRole("button", { name: "Sign in" }))

    expect(await screen.findByText(/did not keep the session cookie/i)).toBeInTheDocument()
    expect(invalidateSpy).not.toHaveBeenCalled()
  })

  it("shows Incorrect password on 401 and server message on 429 lockout", async () => {
    const user = userEvent.setup()
    vi.spyOn(api, "post")
      .mockRejectedValueOnce(new ApiError(401, "unauthorized"))
      .mockRejectedValueOnce(new ApiError(429, "Too many failed attempts; try again later"))

    renderWithProviders(<LoginPage />)

    const input = screen.getByLabelText(/admin password/i)
    const submit = screen.getByRole("button", { name: "Sign in" })

    await user.type(input, "wrong")
    await user.click(submit)
    expect(await screen.findByText("Incorrect password")).toBeInTheDocument()

    await user.click(submit)
    expect(await screen.findByText("Too many failed attempts; try again later")).toBeInTheDocument()
  })

  it("shows loading state while pending, blocks duplicate submits, and recovers from a failed /auth/me check", async () => {
    const user = userEvent.setup()
    let resolveLogin!: (v: { ok: boolean }) => void
    const postSpy = vi
      .spyOn(api, "post")
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveLogin = resolve
          }),
      )
      .mockResolvedValueOnce({ ok: true })
    const getSpy = vi
      .spyOn(api, "get")
      .mockRejectedValueOnce(new ApiError(503, "session check unavailable"))
      .mockResolvedValueOnce({ authenticated: true, auth_enabled: true })
    const queryClient = createTestQueryClient()
    const invalidateSpy = vi.spyOn(queryClient, "invalidateQueries")

    renderWithProviders(<LoginPage />, { queryClient })

    const input = screen.getByLabelText(/admin password/i)
    const submit = screen.getByRole("button", { name: "Sign in" })

    await user.type(input, "secret")
    await user.click(submit)

    await waitFor(() => {
      expect(submit).toHaveAttribute("data-loading")
    })
    expect(submit).toBeDisabled()
    await user.click(submit)
    expect(postSpy).toHaveBeenCalledTimes(1)

    resolveLogin({ ok: true })
    expect(await screen.findByText("session check unavailable")).toBeInTheDocument()
    expect(submit).not.toHaveAttribute("data-loading")
    expect(submit).toBeEnabled()
    expect(invalidateSpy).not.toHaveBeenCalled()

    // Retrying after error succeeds and clears the error alert.
    await user.click(submit)
    await waitFor(() => {
      expect(invalidateSpy).toHaveBeenCalledTimes(1)
    })
    expect(getSpy).toHaveBeenCalledTimes(2)
    expect(screen.queryByText("session check unavailable")).not.toBeInTheDocument()
  })
})

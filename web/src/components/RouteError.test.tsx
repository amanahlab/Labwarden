import { createMemoryRouter, RouterProvider } from "react-router"
import { ChakraProvider } from "@chakra-ui/react"
import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { RouteError } from "@/components/RouteError"
import { system } from "@/theme"

const RELOADED_KEY = "labwarden-chunk-reload"

function renderRouteWithError(opts: { throwInRender?: unknown; loader?: () => never }) {
  function FailingRoute(): null {
    throw opts.throwInRender
  }
  const router = createMemoryRouter(
    [
      {
        path: "/",
        element: opts.throwInRender !== undefined ? <FailingRoute /> : <div />,
        loader: opts.loader,
        HydrateFallback: () => null,
        errorElement: <RouteError />,
      },
    ],
    { initialEntries: ["/"] },
  )
  return render(
    <ChakraProvider value={system}>
      <RouterProvider router={router} />
    </ChakraProvider>,
  )
}

describe("RouteError", () => {
  const originalLocation = window.location
  let reloadMock: ReturnType<typeof vi.fn>

  beforeEach(() => {
    sessionStorage.clear()
    reloadMock = vi.fn()
    Object.defineProperty(window, "location", {
      configurable: true,
      value: { ...originalLocation, reload: reloadMock },
    })
    const origError = console.error
    vi.spyOn(console, "error").mockImplementation((...args: unknown[]) => {
      const msg = args.map(String).join(" ")
      if (
        msg.includes("Failed to fetch dynamically imported module") ||
        msg.includes("Importing a module script failed") ||
        msg.includes("boom: unexpected render failure") ||
        msg.includes("ErrorBoundary") ||
        msg.includes("React Router caught")
      ) {
        return
      }
      origError(...args)
    })
  })

  afterEach(() => {
    Object.defineProperty(window, "location", {
      configurable: true,
      value: originalLocation,
    })
    sessionStorage.clear()
    vi.restoreAllMocks()
  })

  it("auto-reloads once on a stale chunk error and renders nothing until reload", async () => {
    renderRouteWithError({
      throwInRender: new Error("Failed to fetch dynamically imported module: /assets/Hosts-abc.js"),
    })

    await waitFor(() => {
      expect(reloadMock).toHaveBeenCalledTimes(1)
    })
    expect(sessionStorage.getItem(RELOADED_KEY)).not.toBeNull()
    expect(screen.queryByText("LabWarden was updated")).not.toBeInTheDocument()
  })

  it("avoids reload loops when a stale chunk error happens within 10s of a reload", () => {
    sessionStorage.setItem(RELOADED_KEY, String(Date.now()))

    renderRouteWithError({
      throwInRender: new Error("Importing a module script failed"),
    })

    expect(reloadMock).not.toHaveBeenCalled()
    expect(screen.getByText("LabWarden was updated")).toBeInTheDocument()
    expect(screen.getByText("Reload to get the new version.")).toBeInTheDocument()
  })

  it("renders status and statusText for route error responses", async () => {
    renderRouteWithError({
      loader: () => {
        throw new Response(null, { status: 404, statusText: "Not Found" })
      },
    })

    expect(await screen.findByText("This page failed to load")).toBeInTheDocument()
    expect(screen.getByText("404 Not Found")).toBeInTheDocument()
  })

  it("renders generic Error message and reloads when clicking Reload", async () => {
    const user = userEvent.setup()
    renderRouteWithError({
      throwInRender: new Error("boom: unexpected render failure"),
    })

    expect(screen.getByText("This page failed to load")).toBeInTheDocument()
    expect(screen.getByText("boom: unexpected render failure")).toBeInTheDocument()

    await user.click(screen.getByRole("button", { name: /reload/i }))
    expect(reloadMock).toHaveBeenCalledTimes(1)
  })
})

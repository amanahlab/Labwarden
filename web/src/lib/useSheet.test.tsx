import type { ReactNode } from "react"
import { MemoryRouter, useLocation, useNavigate } from "react-router"
import { act, renderHook } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import { useSheet } from "@/lib/useSheet"

function renderSheet(initialEntries: string[], name: string, extraKeys?: readonly string[]) {
  function Wrapper({ children }: { children: ReactNode }) {
    return <MemoryRouter initialEntries={initialEntries}>{children}</MemoryRouter>
  }
  return renderHook(
    () => ({
      sheet: useSheet(name, extraKeys),
      location: useLocation(),
      navigate: useNavigate(),
    }),
    { wrapper: Wrapper },
  )
}

describe("useSheet", () => {
  it("opens via show/showWith with pushed history state and closes via navigate(-1)", () => {
    const { result } = renderSheet(["/hosts?q=nas"], "edit-host")
    expect(result.current.sheet.open).toBe(false)
    const beforeKey = result.current.location.key

    // Calling hide while closed is a no-op.
    act(() => {
      result.current.sheet.hide()
    })
    expect(result.current.location.pathname + result.current.location.search).toBe("/hosts?q=nas")
    expect(result.current.location.key).toBe(beforeKey)

    act(() => {
      result.current.sheet.showWith({ id: 42 })
    })
    expect(result.current.sheet.open).toBe(true)
    expect(result.current.location.search).toBe("?q=nas&sheet=edit-host&id=42")
    expect(result.current.location.state).toEqual({ sheet: "edit-host" })
    expect(result.current.location.key).not.toBe(beforeKey)

    act(() => {
      result.current.sheet.hide()
    })
    expect(result.current.sheet.open).toBe(false)
    expect(result.current.location.search).toBe("?q=nas")
    expect(result.current.location.key).toBe(beforeKey)
    expect(result.current.location.state).toBeNull()
  })

  it("replaces history in place when closing a directly linked sheet so Back does not reopen it", () => {
    const { result } = renderSheet(
      ["/overview", "/hosts?q=nas&sheet=edit-host&id=42&tab=targets"],
      "edit-host",
      ["id", "tab"],
    )
    expect(result.current.sheet.open).toBe(true)

    act(() => {
      result.current.sheet.hide()
    })
    expect(result.current.sheet.open).toBe(false)
    expect(result.current.location.pathname + result.current.location.search).toBe("/hosts?q=nas")

    // Because hide() replaced the direct-link entry rather than pushing, Back steps to /overview.
    act(() => {
      result.current.navigate(-1)
    })
    expect(result.current.location.pathname + result.current.location.search).toBe("/overview")
    expect(result.current.sheet.open).toBe(false)
  })

  it("guards against double-closing before the URL updates", () => {
    const { result } = renderSheet(["/overview", "/hosts"], "add-host")

    act(() => {
      result.current.sheet.show()
    })
    expect(result.current.sheet.open).toBe(true)
    expect(result.current.location.pathname).toBe("/hosts")

    // Calling hide twice in the same tick must step back only once (to /hosts, not /overview).
    act(() => {
      result.current.sheet.hide()
      result.current.sheet.hide()
    })
    expect(result.current.sheet.open).toBe(false)
    expect(result.current.location.pathname).toBe("/hosts")
    expect(result.current.location.search).toBe("")
  })
})

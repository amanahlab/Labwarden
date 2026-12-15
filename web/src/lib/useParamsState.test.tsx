import type { ReactNode } from "react"
import { MemoryRouter, useLocation } from "react-router"
import { act, renderHook } from "@testing-library/react"
import { describe, expect, it } from "vitest"
import { useParamsState } from "@/lib/useParamsState"

function renderParams(initialUrl: string, defaults: Record<string, string> = {}) {
  function Wrapper({ children }: { children: ReactNode }) {
    return <MemoryRouter initialEntries={[initialUrl]}>{children}</MemoryRouter>
  }
  return renderHook(
    () => ({
      params: useParamsState(defaults),
      location: useLocation(),
    }),
    { wrapper: Wrapper },
  )
}

describe("useParamsState", () => {
  it("reads defaults and omits empty, null, undefined, and default values from the URL", () => {
    const { result } = renderParams("/vulns", { sort: "risk", order: "desc", size: "50" })

    expect(result.current.params.get("sort")).toBe("risk")
    expect(result.current.params.sort).toBe("risk")
    expect(result.current.params.order).toBe("desc")
    expect(result.current.params.page).toBe(1)
    expect(result.current.params.size).toBe(50)

    act(() => {
      result.current.params.set({ q: "openssl", sort: "risk", empty: "", missing: undefined, cleared: null })
    })
    expect(result.current.location.search).toBe("?q=openssl")

    act(() => {
      result.current.params.set({ q: "" })
    })
    expect(result.current.location.search).toBe("")
  })

  it("reads and writes comma-separated list parameters", () => {
    const { result } = renderParams("/vulns?severity=Critical,,High")
    expect(result.current.params.getList("severity")).toEqual(["Critical", "High"])
    expect(result.current.params.getList("status")).toEqual([])

    act(() => {
      result.current.params.set({ status: ["open", "acknowledged"] })
    })
    expect(result.current.params.getList("status")).toEqual(["open", "acknowledged"])

    act(() => {
      result.current.params.set({ severity: [] })
    })
    expect(result.current.params.getList("severity")).toEqual([])
    expect(result.current.location.search).not.toContain("severity")
  })

  it("resets page on non-page updates and clamps invalid page/size values", () => {
    const { result } = renderParams("/hosts?page=-3&size=0")
    expect(result.current.params.page).toBe(1)
    expect(result.current.params.size).toBe(25)

    act(() => {
      result.current.params.set({ page: 3 })
    })
    expect(result.current.params.page).toBe(3)
    expect(result.current.location.search).toContain("page=3")

    act(() => {
      result.current.params.set({ group: "prod" })
    })
    expect(result.current.params.page).toBe(1)
    expect(result.current.location.search).not.toContain("page=")
    expect(result.current.params.get("group")).toBe("prod")
  })

  it("flips sort order on the active column and resets to desc on a new column", () => {
    const { result } = renderParams("/vulns", { sort: "risk", order: "desc" })

    act(() => {
      result.current.params.toggleSort("risk")
    })
    expect(result.current.params.sort).toBe("risk")
    expect(result.current.params.order).toBe("asc")

    act(() => {
      result.current.params.toggleSort("hosts")
    })
    expect(result.current.params.sort).toBe("hosts")
    expect(result.current.params.order).toBe("desc")

    act(() => {
      result.current.params.toggleSort("hosts")
    })
    expect(result.current.params.order).toBe("asc")

    act(() => {
      result.current.params.toggleSort("hosts")
    })
    expect(result.current.params.order).toBe("desc")
  })
})

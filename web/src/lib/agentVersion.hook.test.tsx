import type { ReactNode } from "react"
import { QueryClientProvider } from "@tanstack/react-query"
import { renderHook, waitFor } from "@testing-library/react"
import { afterEach, describe, expect, it, vi } from "vitest"
import { api, type SystemInfo } from "@/lib/api"
import { useCurrentAgentVersion } from "@/lib/agentVersion"
import { createTestQueryClient } from "@/test/render"

describe("useCurrentAgentVersion", () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it("fetches agent_version from GET /system", async () => {
    const getSpy = vi.spyOn(api, "get").mockResolvedValue({ agent_version: "0.5.0" } as SystemInfo)
    const qc = createTestQueryClient()
    function Wrapper({ children }: { children: ReactNode }) {
      return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
    }

    const { result } = renderHook(() => useCurrentAgentVersion(), { wrapper: Wrapper })
    expect(result.current).toBeUndefined()

    await waitFor(() => {
      expect(result.current).toBe("0.5.0")
    })
    expect(getSpy).toHaveBeenCalledWith("/system")
  })
})

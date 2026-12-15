import { afterEach, describe, expect, it, vi } from "vitest"
import { ApiError, api, qs, setUnauthorizedHandler } from "@/lib/api"

describe("qs", () => {
  it("omits undefined, null, empty string, false, and empty arrays", () => {
    expect(qs()).toBe("")
    expect(
      qs({
        a: undefined,
        b: null,
        c: "",
        d: false,
        e: [],
      }),
    ).toBe("")
  })

  it("serializes strings, numbers including zero, true, and non-empty arrays", () => {
    const out = qs({
      q: "openssl",
      page: 0,
      kev: true,
      severity: ["Critical", "High"],
    })
    const params = new URLSearchParams(out.slice(1))
    expect(out.startsWith("?")).toBe(true)
    expect(params.get("q")).toBe("openssl")
    expect(params.get("page")).toBe("0")
    expect(params.get("kev")).toBe("true")
    expect(params.get("severity")).toBe("Critical,High")
  })
})

describe("api client", () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    setUnauthorizedHandler(() => {})
  })

  it("sends GET with query string and same-origin credentials without JSON body headers", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    )
    vi.stubGlobal("fetch", fetchMock)

    const res = await api.get<{ ok: boolean }>("/hosts", { group: "prod", kev: false })
    expect(res).toEqual({ ok: true })
    expect(fetchMock).toHaveBeenCalledWith("/api/v1/hosts?group=prod", {
      method: "GET",
      credentials: "same-origin",
      headers: undefined,
      body: undefined,
    })
  })

  it("sends POST, PUT, PATCH, and DELETE with appropriate headers and JSON bodies", async () => {
    const fetchMock = vi.fn().mockImplementation(() =>
      Promise.resolve(
        new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    )
    vi.stubGlobal("fetch", fetchMock)

    await api.post("/tokens")
    expect(fetchMock).toHaveBeenLastCalledWith("/api/v1/tokens", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    })

    await api.put("/triage", { status: "ignored" })
    expect(fetchMock).toHaveBeenLastCalledWith("/api/v1/triage", {
      method: "PUT",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: "ignored" }),
    })

    await api.patch("/hosts/1", { group: "db" })
    expect(fetchMock).toHaveBeenLastCalledWith("/api/v1/hosts/1", {
      method: "PATCH",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ group: "db" }),
    })

    await api.del("/hosts/1")
    expect(fetchMock).toHaveBeenLastCalledWith("/api/v1/hosts/1", {
      method: "DELETE",
      credentials: "same-origin",
      headers: undefined,
      body: undefined,
    })
  })

  it("throws ApiError using JSON error message or statusText fallback", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce(
          new Response(JSON.stringify({ error: "host not found" }), {
            status: 404,
            statusText: "Not Found",
          }),
        )
        .mockResolvedValueOnce(
          new Response("upstream gateway failed", {
            status: 502,
            statusText: "Bad Gateway",
          }),
        ),
    )

    await expect(api.get("/hosts/999")).rejects.toMatchObject({
      name: "Error",
      status: 404,
      message: "host not found",
    })
    await expect(api.get("/hosts/999")).rejects.toBeInstanceOf(ApiError)
  })

  it("uses statusText when an error response is not JSON or omits error", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce(
          new Response("plain text error", {
            status: 502,
            statusText: "Bad Gateway",
          }),
        )
        .mockResolvedValueOnce(
          new Response(JSON.stringify({ detail: "missing error key" }), {
            status: 500,
            statusText: "Internal Server Error",
          }),
        ),
    )

    await expect(api.post("/notify/test")).rejects.toMatchObject({
      status: 502,
      message: "Bad Gateway",
    })
    await expect(api.post("/notify/test")).rejects.toMatchObject({
      status: 500,
      message: "Internal Server Error",
    })
  })

  it("invokes unauthorized handler on 401 except for /auth/* endpoints", async () => {
    const onUnauthorized = vi.fn()
    setUnauthorizedHandler(onUnauthorized)
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(() =>
        Promise.resolve(
          new Response(JSON.stringify({ error: "unauthorized" }), {
            status: 401,
            statusText: "Unauthorized",
          }),
        ),
      ),
    )

    await expect(api.post("/auth/login", { password: "wrong" })).rejects.toMatchObject({ status: 401 })
    expect(onUnauthorized).not.toHaveBeenCalled()

    await expect(api.get("/hosts")).rejects.toMatchObject({ status: 401 })
    expect(onUnauthorized).toHaveBeenCalledTimes(1)
  })
})

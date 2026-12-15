import { useState } from "react"
import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { ApiError, api, type TriageRule, type TriageStatus } from "@/lib/api"
import { DAY_MS } from "@/lib/triage"
import { DeleteTriageRuleButton, ExpiryBadge, ScopeBadge, TriageFields } from "@/components/triage"
import { toaster } from "@/components/ui/toaster"
import { renderWithProviders } from "@/test/render"

function ControlledTriageFields({
  onChange,
}: {
  onChange?: (state: { scope: string; status: TriageStatus; expiryPreset: string; customExpiry: string; note: string }) => void
}) {
  const [scope, setScope] = useState("global")
  const [status, setStatus] = useState<TriageStatus>("open")
  const [expiryPreset, setExpiryPreset] = useState("")
  const [customExpiry, setCustomExpiry] = useState("")
  const [note, setNote] = useState("")

  const emit = (next: Partial<{ scope: string; status: TriageStatus; expiryPreset: string; customExpiry: string; note: string }>) => {
    onChange?.({ scope, status, expiryPreset, customExpiry, note, ...next })
  }

  return (
    <TriageFields
      scope={scope}
      onScopeChange={(v) => {
        setScope(v)
        emit({ scope: v })
      }}
      scopeOptions={[
        ["global", "All hosts"],
        ["host:7", "Host: nas-01"],
      ]}
      status={status}
      onStatusChange={(v) => {
        setStatus(v)
        emit({ status: v })
      }}
      expiryPreset={expiryPreset}
      onExpiryPresetChange={(v) => {
        setExpiryPreset(v)
        emit({ expiryPreset: v })
      }}
      customExpiry={customExpiry}
      onCustomExpiryChange={(v) => {
        setCustomExpiry(v)
        emit({ customExpiry: v })
      }}
      note={note}
      onNoteChange={(v) => {
        setNote(v)
        emit({ note: v })
      }}
    />
  )
}

function makeRule(overrides: Partial<TriageRule> = {}): TriageRule {
  return {
    id: 55,
    vuln_id: "CVE-2026-1234",
    severity: "High",
    kev: false,
    scope: "host",
    host_id: 7,
    target_id: 0,
    group: "",
    scope_label: "nas-01",
    status: "ignored",
    note: "mitigated",
    expires_at: "",
    expired: false,
    created_at: "2026-06-01T00:00:00Z",
    updated_at: "2026-06-01T00:00:00Z",
    ...overrides,
  }
}

describe("TriageFields", () => {
  afterEach(() => {
    vi.useRealTimers()
  })

  it("updates scope, status, UTC-boundary custom expiration validation, and note", async () => {
    // 23:30 UTC on 2026-06-15 is already 2026-06-16 in UTC+14 and still 2026-06-15 in UTC-7.
    vi.useFakeTimers({ toFake: ["Date"] })
    vi.setSystemTime(Date.parse("2026-06-15T23:30:00.000Z"))
    const user = userEvent.setup()
    const onChange = vi.fn()
    renderWithProviders(<ControlledTriageFields onChange={onChange} />)

    await user.selectOptions(screen.getByRole("combobox", { name: "Scope" }), "host:7")
    await user.click(screen.getByText("Ignored"))
    await user.selectOptions(screen.getByRole("combobox", { name: "Expiration" }), "custom")

    const dateInput = screen.getByLabelText("Custom expiration date")
    expect(dateInput).toHaveAttribute("min", "2026-06-15")

    // Yesterday in UTC is rejected.
    await user.type(dateInput, "2026-06-14")
    expect(screen.getByText("Choose today or a future date (expires at 23:59 UTC).")).toBeInTheDocument()

    // Today in UTC is accepted (expires at 23:59 UTC).
    await user.clear(dateInput)
    await user.type(dateInput, "2026-06-15")
    expect(screen.queryByText("Choose today or a future date (expires at 23:59 UTC).")).not.toBeInTheDocument()
    expect(screen.getByText(/revert to open/i)).toBeInTheDocument()

    // Tomorrow in UTC is accepted.
    await user.clear(dateInput)
    await user.type(dateInput, "2026-06-16")
    expect(screen.queryByText("Choose today or a future date (expires at 23:59 UTC).")).not.toBeInTheDocument()

    await user.type(screen.getByRole("textbox", { name: "Note" }), "Ticket #42")

    expect(onChange).toHaveBeenLastCalledWith({
      scope: "host:7",
      status: "ignored",
      expiryPreset: "custom",
      customExpiry: "2026-06-16",
      note: "Ticket #42",
    })
  })
})

describe("ExpiryBadge and ScopeBadge", () => {
  const NOW = Date.parse("2026-06-15T12:00:00.000Z")

  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(NOW)
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it("renders never, expired, soon, and active ExpiryBadge states", () => {
    const { rerender } = renderWithProviders(<ExpiryBadge />)
    expect(screen.getByText("Never")).toBeInTheDocument()

    rerender(<ExpiryBadge expiresAt="2026-06-01T00:00:00Z" expired />)
    expect(screen.getByText("Expired")).toBeInTheDocument()

    rerender(<ExpiryBadge expiresAt={new Date(NOW + 3 * DAY_MS).toISOString()} />)
    expect(screen.getByText("in 3d")).toBeInTheDocument()

    rerender(<ExpiryBadge expiresAt={new Date(NOW + 30 * DAY_MS).toISOString()} />)
    expect(screen.getByText("in 30d")).toBeInTheDocument()
  })

  it("renders ScopeBadge without duplicating the kind label", () => {
    const { rerender } = renderWithProviders(<ScopeBadge scope="global" label="Global" />)
    expect(screen.getAllByText("Global")).toHaveLength(1)

    rerender(<ScopeBadge scope="host" label="nas-01" />)
    expect(screen.getByText("Host")).toBeInTheDocument()
    expect(screen.getByText("nas-01")).toBeInTheDocument()
  })
})

describe("DeleteTriageRuleButton", () => {
  afterEach(() => {
    vi.restoreAllMocks()
  })

  it("confirms deletion in an alertdialog, calls DELETE /triage/:id, and reports errors", async () => {
    const user = userEvent.setup()
    const delSpy = vi
      .spyOn(api, "del")
      .mockResolvedValueOnce({ ok: true })
      .mockRejectedValueOnce(new ApiError(500, "delete failed"))
    const toastSpy = vi.spyOn(toaster, "create").mockImplementation(() => "")
    const onDeleted = vi.fn()

    renderWithProviders(<DeleteTriageRuleButton rule={makeRule()} onDeleted={onDeleted} />)

    const trigger = screen.getByRole("button", { name: "Remove triage rule for CVE-2026-1234 (Host: nas-01)" })
    await user.click(trigger)

    const dialog = await screen.findByRole("alertdialog")
    expect(within(dialog).getByText("Remove triage rule?")).toBeInTheDocument()
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }))
    expect(delSpy).not.toHaveBeenCalled()

    await user.click(trigger)
    const confirmDialog = await screen.findByRole("alertdialog")
    await user.click(within(confirmDialog).getByRole("button", { name: "Remove rule" }))

    await waitFor(() => {
      expect(delSpy).toHaveBeenCalledWith("/triage/55")
    })
    expect(onDeleted).toHaveBeenCalledTimes(1)
    expect(toastSpy).toHaveBeenCalledWith(expect.objectContaining({ type: "success", title: "Triage rule removed" }))

    // Error path surfaces an error toast without calling onDeleted again.
    await user.click(trigger)
    const retryDialog = await screen.findByRole("alertdialog")
    await user.click(within(retryDialog).getByRole("button", { name: "Remove rule" }))
    await waitFor(() => {
      expect(toastSpy).toHaveBeenCalledWith(
        expect.objectContaining({ type: "error", title: "Could not remove triage rule", description: "delete failed" }),
      )
    })
    expect(onDeleted).toHaveBeenCalledTimes(1)
  })
})

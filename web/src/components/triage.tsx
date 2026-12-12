import { useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { Badge, Button, Dialog, Field, HStack, IconButton, Input, Portal, RadioCard, Stack, Text, Textarea } from "@chakra-ui/react"
import { LuClock, LuTrash2 } from "react-icons/lu"
import { api, TRIAGE_STATUSES, type TriageRule, type TriageScopeKind, type TriageStatus } from "@/lib/api"
import { dateTime, statusLabel } from "@/lib/format"
import { EXPIRY_OPTIONS, SCOPE_LABELS, TRIAGE_HELP, describeExpiry, todayUTCDate } from "@/lib/triage"
import { Select } from "@/components/common"
import { Tooltip } from "@/components/ui/tooltip"
import { toaster } from "@/components/ui/toaster"

export interface TriageFieldsProps {
  scope: string
  onScopeChange: (next: string) => void
  scopeOptions: [string, string][]
  status: TriageStatus
  onStatusChange: (next: TriageStatus) => void
  expiryPreset: string
  onExpiryPresetChange: (next: string) => void
  customExpiry: string
  onCustomExpiryChange: (next: string) => void
  note: string
  onNoteChange: (next: string) => void
}

export function TriageFields(props: TriageFieldsProps) {
  const minDate = todayUTCDate()
  const customInPast = props.expiryPreset === "custom" && !!props.customExpiry && props.customExpiry < minDate

  return (
    <Stack gap="5">
      <Field.Root>
        <Field.Label>Scope</Field.Label>
        <Select label="Scope" w="full" value={props.scope} onChange={props.onScopeChange} options={props.scopeOptions} />
      </Field.Root>
      <RadioCard.Root value={props.status} onValueChange={(e) => e.value && props.onStatusChange(e.value as TriageStatus)} variant="outline" size="sm">
        <RadioCard.Label>Status</RadioCard.Label>
        <Stack gap="2">
          {TRIAGE_STATUSES.map((s) => (
            <RadioCard.Item key={s} value={s} _checked={{ bg: "bg.muted" }}>
              <RadioCard.ItemHiddenInput />
              <RadioCard.ItemControl>
                <RadioCard.ItemContent>
                  <RadioCard.ItemText>{statusLabel(s)}</RadioCard.ItemText>
                  <RadioCard.ItemDescription>{TRIAGE_HELP[s]}</RadioCard.ItemDescription>
                </RadioCard.ItemContent>
                <RadioCard.ItemIndicator />
              </RadioCard.ItemControl>
            </RadioCard.Item>
          ))}
        </Stack>
      </RadioCard.Root>
      <Field.Root invalid={customInPast}>
        <Field.Label>Expiration</Field.Label>
        <Select label="Expiration" w="full" value={props.expiryPreset} onChange={props.onExpiryPresetChange} options={EXPIRY_OPTIONS} />
        {props.expiryPreset === "custom" && (
          <Input
            mt="2"
            size="sm"
            bg="surface"
            type="date"
            min={minDate}
            value={props.customExpiry}
            onChange={(e) => props.onCustomExpiryChange(e.currentTarget.value)}
            aria-label="Custom expiration date"
          />
        )}
        {customInPast ? (
          <Field.ErrorText>Choose today or a future date (expires at 23:59 UTC).</Field.ErrorText>
        ) : (
          <Field.HelperText>Expired rules stop suppressing findings and revert to open.</Field.HelperText>
        )}
      </Field.Root>
      <Field.Root>
        <Field.Label>Note</Field.Label>
        <Textarea
          rows={4}
          value={props.note}
          onChange={(e) => props.onNoteChange(e.currentTarget.value)}
          placeholder="Why, ticket link, mitigation…"
          maxLength={2000}
        />
      </Field.Root>
    </Stack>
  )
}

export function ExpiryBadge({ expiresAt, expired }: { expiresAt?: string; expired?: boolean }) {
  const status = describeExpiry(expiresAt, expired)
  if (status.kind === "never") {
    return (
      <Text as="span" color="fg.muted" whiteSpace="nowrap">
        Never
      </Text>
    )
  }
  if (status.kind === "expired") {
    return (
      <Tooltip content={`Expired ${dateTime(expiresAt)}`}>
        <Badge colorPalette="red" variant="subtle" size="sm" gap="1" whiteSpace="nowrap">
          <LuClock />
          Expired
        </Badge>
      </Tooltip>
    )
  }
  // Yellow for expiring soon ("needs a look"); Signal orange is reserved for KEV only.
  if (status.kind === "soon") {
    return (
      <Tooltip content={`Expires ${dateTime(expiresAt)}`}>
        <Badge colorPalette="yellow" variant="subtle" size="sm" gap="1" whiteSpace="nowrap" fontVariantNumeric="tabular-nums">
          <LuClock />
          {status.label}
        </Badge>
      </Tooltip>
    )
  }
  return (
    <Tooltip content={`Expires ${dateTime(expiresAt)}`}>
      <Text as="span" color="fg.muted" whiteSpace="nowrap" fontVariantNumeric="tabular-nums">
        {status.label}
      </Text>
    </Tooltip>
  )
}

export function ScopeBadge({ scope, label }: { scope: TriageScopeKind; label?: string }) {
  const kind = SCOPE_LABELS[scope] ?? scope
  const detail = label && label.toLowerCase() !== kind.toLowerCase() ? label : ""
  return (
    <HStack gap="1.5" minW="0">
      <Badge variant="outline" size="sm" flexShrink={0}>
        {kind}
      </Badge>
      {detail && (
        <Text truncate textStyle="sm" title={detail}>
          {detail}
        </Text>
      )}
    </HStack>
  )
}

export function DeleteTriageRuleButton({ rule, onDeleted }: { rule: TriageRule; onDeleted?: () => void }) {
  const [open, setOpen] = useState(false)
  const qc = useQueryClient()
  const del = useMutation({
    mutationFn: () => api.del(`/triage/${rule.id}`),
    onSuccess: () => {
      toaster.create({ type: "success", title: "Triage rule removed" })
      qc.invalidateQueries()
      setOpen(false)
      onDeleted?.()
    },
    onError: (e) => toaster.create({ type: "error", title: "Could not remove triage rule", description: (e as Error).message }),
  })
  const scopeDesc = rule.scope === "global" ? "All hosts" : `${SCOPE_LABELS[rule.scope]}: ${rule.scope_label}`

  return (
    <Dialog.Root role="alertdialog" size="sm" open={open} onOpenChange={(e) => setOpen(e.open)}>
      <Dialog.Trigger asChild>
        <IconButton size="xs" variant="ghost" colorPalette="red" aria-label={`Remove triage rule for ${rule.vuln_id} (${scopeDesc})`}>
          <LuTrash2 />
        </IconButton>
      </Dialog.Trigger>
      <Portal>
        <Dialog.Backdrop />
        <Dialog.Positioner>
          <Dialog.Content>
            <Dialog.Header>
              <Dialog.Title>Remove triage rule?</Dialog.Title>
            </Dialog.Header>
            <Dialog.Body>
              <Text textStyle="sm">
                This removes the{" "}
                <Text as="span" fontWeight="medium">
                  {statusLabel(rule.status).toLowerCase()}
                </Text>{" "}
                rule for{" "}
                <Text as="span" fontFamily="mono" fontWeight="medium">
                  {rule.vuln_id}
                </Text>{" "}
                ({scopeDesc}). Affected findings will fall back to any broader rule or revert to open.
              </Text>
            </Dialog.Body>
            <Dialog.Footer>
              <Dialog.ActionTrigger asChild>
                <Button variant="outline" size="sm">
                  Cancel
                </Button>
              </Dialog.ActionTrigger>
              <Button colorPalette="red" size="sm" onClick={() => del.mutate()} loading={del.isPending}>
                Remove rule
              </Button>
            </Dialog.Footer>
          </Dialog.Content>
        </Dialog.Positioner>
      </Portal>
    </Dialog.Root>
  )
}

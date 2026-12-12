import { useMemo, useState } from "react"
import { Link, useParams } from "react-router"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import {
  Badge,
  Breadcrumb,
  Button,
  DataList,
  Grid,
  HStack,
  Heading,
  Link as CLink,
  Skeleton,
  Stack,
  Table,
  Text,
  Wrap,
} from "@chakra-ui/react"
import { LuExternalLink, LuPencil } from "react-icons/lu"
import { api, type FindingRow, type TriageRule, type TriageStatus, type VulnDetail } from "@/lib/api"
import { ago, dateTime, pct, splitList, statusLabel } from "@/lib/format"
import {
  SCOPE_LABELS,
  TRIAGE_HELP,
  decodeScope,
  encodeScope,
  expiryStateFromISO,
  expirySummary,
  expiryToISO,
  todayUTCDate,
} from "@/lib/triage"
import { DataTable, ErrorBox, FixBadge, Header, KevBadge, Mono, Panel, SeverityBadge, TriageBadge } from "@/components/common"
import { DeleteTriageRuleButton, ExpiryBadge, ScopeBadge, TriageFields } from "@/components/triage"
import { Sheet, SheetBody, SheetFooter } from "@/components/Sheet"
import { useSheet } from "@/lib/useSheet"
import { toaster } from "@/components/ui/toaster"

interface VulnResponse {
  vulnerability: VulnDetail
  affected: FindingRow[]
  affected_total: number
  triage_rules: TriageRule[]
}

// Only http(s) values from the vulnerability data become links.
const isWebURL = (u?: string): u is string => !!u && /^https?:\/\//i.test(u)

function cvssLabel(score: number) {
  if (!score) return ""
  if (score >= 9) return "Critical"
  if (score >= 7) return "High"
  if (score >= 4) return "Medium"
  return "Low"
}

export function VulnDetailPage() {
  const { id = "" } = useParams()
  const q = useQuery({ queryKey: ["vuln", id], queryFn: () => api.get<VulnResponse>(`/vulnerabilities/${encodeURIComponent(id)}`) })

  if (q.error) return <ErrorBox error={q.error} />
  if (!q.data) return <Skeleton h="96" rounded="lg" />
  const v = q.data.vulnerability
  const urls = splitList(v.urls).filter(isWebURL)
  const aliases = splitList(v.aliases).filter((a) => a !== v.id)
  const cwes = splitList(v.cwes)

  return (
    <>
      <Breadcrumb.Root mb="3" size="sm">
        <Breadcrumb.List>
          <Breadcrumb.Item>
            <Breadcrumb.Link asChild>
              <Link to="/vulnerabilities">Vulnerabilities</Link>
            </Breadcrumb.Link>
          </Breadcrumb.Item>
          <Breadcrumb.Separator />
          <Breadcrumb.Item>
            <Breadcrumb.CurrentLink>{v.id}</Breadcrumb.CurrentLink>
          </Breadcrumb.Item>
        </Breadcrumb.List>
      </Breadcrumb.Root>

      <Stack gap="2" mb="6">
        <HStack gap="3" wrap="wrap">
          <Heading size="2xl" fontFamily="mono" letterSpacing="-0.02em">
            {v.id}
          </Heading>
          <SeverityBadge severity={v.severity} />
          {v.kev && <KevBadge />}
          <TriageBadge status={v.status} />
        </HStack>
        {aliases.length > 0 && (
          <Text color="fg.muted" textStyle="sm">
            Also known as{" "}
            {aliases.map((a, i) => (
              <span key={a}>
                {i > 0 && ", "}
                <CLink asChild>
                  <Link to={`/vulnerabilities/${encodeURIComponent(a)}`}>{a}</Link>
                </CLink>
              </span>
            ))}
          </Text>
        )}
      </Stack>

      <Grid templateColumns={{ base: "1fr", xl: "2fr 1fr" }} gap="4" mb="4" alignItems="start">
        <Stack gap="4" minW="0">
          <Panel title="Description">
            <Text textStyle="sm" whiteSpace="pre-wrap" color={v.description ? "fg" : "fg.muted"}>
              {v.description || "No description was provided by the vulnerability data sources."}
            </Text>
            {urls.length > 0 && (
              <Stack mt="4" gap="1">
                <Text textStyle="xs" fontWeight="semibold" color="fg.muted" textTransform="uppercase" letterSpacing="wider">
                  References
                </Text>
                {urls.slice(0, 12).map((u) => (
                  <CLink key={u} href={u} target="_blank" rel="noopener noreferrer" textStyle="sm" colorPalette="blue" color="colorPalette.fg" wordBreak="break-all">
                    {u} <LuExternalLink />
                  </CLink>
                ))}
                {urls.length > 12 && (
                  <Text textStyle="xs" color="fg.muted">
                    and {urls.length - 12} more
                  </Text>
                )}
              </Stack>
            )}
          </Panel>
        </Stack>
        <Stack gap="4">
          <Panel title="Scoring">
            <DataList.Root orientation="horizontal" size="sm">
              <DataList.Item>
                <DataList.ItemLabel>CVSS</DataList.ItemLabel>
                <DataList.ItemValue>
                  {v.cvss ? (
                    <Stack gap="0.5">
                      <Text fontWeight="semibold">
                        {v.cvss.toFixed(1)} <Text as="span" color="fg.muted" fontWeight="normal">{cvssLabel(v.cvss)}</Text>
                      </Text>
                      {v.cvss_vector && <Mono color="fg.muted">{v.cvss_vector}</Mono>}
                    </Stack>
                  ) : (
                    "—"
                  )}
                </DataList.ItemValue>
              </DataList.Item>
              <DataList.Item>
                <DataList.ItemLabel>EPSS</DataList.ItemLabel>
                <DataList.ItemValue>
                  {v.epss ? `${pct(v.epss, 2)} chance of exploitation in 30 days (${pct(v.epss_pct, 0)} percentile)` : "—"}
                </DataList.ItemValue>
              </DataList.Item>
              <DataList.Item>
                <DataList.ItemLabel>Risk score</DataList.ItemLabel>
                <DataList.ItemValue>{v.risk ? v.risk.toFixed(2) : "—"}</DataList.ItemValue>
              </DataList.Item>
              <DataList.Item>
                <DataList.ItemLabel>Weakness</DataList.ItemLabel>
                <DataList.ItemValue>
                  <Wrap gap="1">
                    {cwes.length
                      ? cwes.map((c) => (
                          <Badge key={c} variant="outline" size="sm">
                            {c}
                          </Badge>
                        ))
                      : "—"}
                  </Wrap>
                </DataList.ItemValue>
              </DataList.Item>
              <DataList.Item>
                <DataList.ItemLabel>Source</DataList.ItemLabel>
                <DataList.ItemValue>
                  <Stack gap="0">
                    <Text>{v.namespace || "—"}</Text>
                    {isWebURL(v.data_source) && (
                      <CLink href={v.data_source} target="_blank" rel="noopener noreferrer" textStyle="xs" color="fg.muted" wordBreak="break-all">
                        {v.data_source}
                      </CLink>
                    )}
                  </Stack>
                </DataList.ItemValue>
              </DataList.Item>
              <DataList.Item>
                <DataList.ItemLabel>First seen</DataList.ItemLabel>
                <DataList.ItemValue title={dateTime(v.first_seen)}>{ago(v.first_seen)}</DataList.ItemValue>
              </DataList.Item>
            </DataList.Root>
          </Panel>
          <TriagePanel v={v} affected={q.data.affected} rules={q.data.triage_rules ?? []} />
        </Stack>
      </Grid>

      <Heading size="md" mb="3">
        Affected packages{" "}
        <Text as="span" color="fg.muted" fontWeight="normal">
          ({q.data.affected_total})
        </Text>
      </Heading>
      <DataTable minW="5xl">
        <Table.Header>
          <Table.Row>
            <Header>Host</Header>
            <Header>Target</Header>
            <Header>Package</Header>
            <Header>Type</Header>
            <Header>Fix</Header>
            <Header>Location</Header>
            <Header>First seen</Header>
            <Header>Status</Header>
          </Table.Row>
        </Table.Header>
        <Table.Body>
          {q.data.affected.map((f) => (
            <Table.Row key={f.id}>
              <Table.Cell>
                <CLink asChild fontWeight="medium">
                  <Link to={`/hosts/${f.host_id}`}>{f.host_name}</Link>
                </CLink>
                <Text textStyle="xs" color="fg.muted">
                  {f.group}
                </Text>
              </Table.Cell>
              <Table.Cell maxW="56">
                <Text truncate title={f.target_name}>
                  {f.target_name}
                </Text>
              </Table.Cell>
              <Table.Cell>
                <Text fontWeight="medium">
                  {f.pkg_name}{" "}
                  <Text as="span" color="fg.muted" fontWeight="normal">
                    {f.pkg_version}
                  </Text>
                </Text>
              </Table.Cell>
              <Table.Cell color="fg.muted">{f.pkg_type}</Table.Cell>
              <Table.Cell>
                <FixBadge state={f.fix_state} versions={f.fix_versions} />
              </Table.Cell>
              <Table.Cell maxW="72">
                <Mono color="fg.muted" truncate>
                  {f.location || "—"}
                </Mono>
              </Table.Cell>
              <Table.Cell color="fg.muted" whiteSpace="nowrap">
                {ago(f.first_seen)}
              </Table.Cell>
              <Table.Cell>
                <TriageBadge status={f.status} />
              </Table.Cell>
            </Table.Row>
          ))}
        </Table.Body>
      </DataTable>
      {q.data.affected_total > q.data.affected.length && (
        <Text mt="2" textStyle="sm" color="fg.muted">
          Showing the first {q.data.affected.length}.{" "}
          <CLink asChild>
            <Link to={`/vulnerabilities?view=findings&q=${encodeURIComponent(v.id)}&status=all`}>See all instances</Link>
          </CLink>
        </Text>
      )}
    </>
  )
}

// The current triage, read-only; changing it happens in a sheet.
function TriagePanel({ v, affected, rules }: { v: VulnDetail; affected: FindingRow[]; rules: TriageRule[] }) {
  const sheet = useSheet("triage")
  const overrides = rules.filter((r) => r.scope !== "global" || r.expired)

  return (
    <Panel
      title="Triage"
      subtitle="Applies to every host, unless a group, host or target overrides it"
      actions={
        <Button size="sm" variant="outline" flexShrink={0} onClick={sheet.show}>
          <LuPencil /> Triage
        </Button>
      }
    >
      <Stack gap="2">
        <HStack gap="2" wrap="wrap">
          <TriageBadge status={v.status} />
          {v.expires_at && (
            <Text textStyle="xs" color="fg.muted">
              until {dateTime(v.expires_at)}
            </Text>
          )}
        </HStack>
        <Text textStyle="sm" color="fg.muted">
          {TRIAGE_HELP[v.status]}
        </Text>
        {v.note && (
          <Text textStyle="sm" whiteSpace="pre-wrap">
            {v.note}
          </Text>
        )}
        {overrides.length > 0 && (
          <Stack gap="2.5" pt="3" mt="1" borderTopWidth="1px">
            <Text textStyle="xs" fontWeight="semibold" color="fg.muted" textTransform="uppercase" letterSpacing="wider">
              Overrides &amp; rules
            </Text>
            {overrides.map((rule) => (
              <HStack key={rule.id} justify="space-between" align="start" gap="2">
                <Stack gap="1" minW="0">
                  <HStack gap="1.5" wrap="wrap">
                    <ScopeBadge scope={rule.scope} label={rule.scope_label} />
                    <TriageBadge status={rule.status} />
                    {rule.expires_at && <ExpiryBadge expiresAt={rule.expires_at} expired={rule.expired} />}
                  </HStack>
                  {rule.note && (
                    <Text textStyle="xs" color="fg.muted" whiteSpace="pre-wrap">
                      {rule.note}
                    </Text>
                  )}
                </Stack>
                <DeleteTriageRuleButton rule={rule} />
              </HStack>
            ))}
          </Stack>
        )}
      </Stack>
      <Sheet
        open={sheet.open}
        onClose={sheet.hide}
        title={`Triage ${v.id}`}
        description="Decide for every host at once, or override for a group, host or target."
      >
        {sheet.open && <TriageForm v={v} affected={affected} rules={rules} onDone={sheet.hide} />}
      </Sheet>
    </Panel>
  )
}

function TriageForm({ v, affected, rules, onDone }: { v: VulnDetail; affected: FindingRow[]; rules: TriageRule[]; onDone: () => void }) {
  const qc = useQueryClient()
  const rulesByScope = useMemo(() => {
    const m = new Map<string, TriageRule>()
    for (const r of rules) m.set(encodeScope(r), r)
    return m
  }, [rules])

  const initialRule = rulesByScope.get("global")
  const initialExpiry = expiryStateFromISO(initialRule?.expires_at ?? v.expires_at)

  const [scope, setScope] = useState("global")
  const [status, setStatus] = useState<TriageStatus>(initialRule?.status ?? v.status)
  const [note, setNote] = useState(initialRule?.note ?? v.note)
  const [expiryPreset, setExpiryPreset] = useState(initialExpiry.preset)
  const [customExpiry, setCustomExpiry] = useState(initialExpiry.customDate)

  const scopeOptions = useMemo<[string, string][]>(() => {
    const opts = new Map<string, string>([["global", "All hosts"]])
    const groups = [...new Set(affected.map((f) => f.group).filter(Boolean))].sort((a, b) => a.localeCompare(b))
    for (const g of groups) opts.set(`group:${g}`, `Group: ${g}`)

    const hosts = new Map<number, string>()
    const targets = new Map<number, string>()
    for (const f of affected) {
      hosts.set(f.host_id, f.host_name)
      targets.set(f.target_id, `${f.host_name} / ${f.target_name}`)
    }
    for (const [id, name] of [...hosts.entries()].sort((a, b) => a[1].localeCompare(b[1]))) {
      opts.set(`host:${id}`, `Host: ${name}`)
    }
    for (const [id, name] of [...targets.entries()].sort((a, b) => a[1].localeCompare(b[1]))) {
      opts.set(`target:${id}`, `Target: ${name}`)
    }
    for (const r of rules) {
      const key = encodeScope(r)
      if (!opts.has(key)) opts.set(key, `${SCOPE_LABELS[r.scope]}: ${r.scope_label}`)
    }
    return [...opts.entries()]
  }, [affected, rules])

  const changeScope = (next: string) => {
    setScope(next)
    const existing = rulesByScope.get(next)
    if (existing) {
      setStatus(existing.status)
      setNote(existing.note)
      const exp = expiryStateFromISO(existing.expires_at)
      setExpiryPreset(exp.preset)
      setCustomExpiry(exp.customDate)
      return
    }
    if (next === "global") {
      setStatus(v.status)
      setNote(v.note)
      const exp = expiryStateFromISO(v.expires_at)
      setExpiryPreset(exp.preset)
      setCustomExpiry(exp.customDate)
      return
    }
    const decoded = decodeScope(next)
    const fallbackStatus =
      decoded.scope === "target"
        ? affected.find((f) => f.target_id === decoded.target_id)?.status
        : decoded.scope === "host"
          ? affected.find((f) => f.host_id === decoded.host_id)?.status
          : decoded.scope === "group"
            ? affected.find((f) => f.group === decoded.group)?.status
            : undefined
    setStatus(fallbackStatus ?? "open")
    setNote("")
    setExpiryPreset("")
    setCustomExpiry("")
  }

  const expiresAt = expiryToISO(expiryPreset, customExpiry)
  const invalidCustomExpiry = expiryPreset === "custom" && (!expiresAt || customExpiry < todayUTCDate())

  const save = useMutation({
    mutationFn: () =>
      api.put(`/vulnerabilities/${encodeURIComponent(v.id)}/triage`, {
        ...decodeScope(scope),
        status,
        note,
        expires_at: expiresAt,
      }),
    onSuccess: () => {
      toaster.create({ type: "success", title: `${v.id} marked ${statusLabel(status).toLowerCase()}` })
      qc.invalidateQueries()
      onDone()
    },
    onError: (e) => toaster.create({ type: "error", title: "Could not save triage", description: (e as Error).message }),
  })

  const scopeLabel = scopeOptions.find(([k]) => k === scope)?.[1] ?? "All hosts"
  const expText = expirySummary(expiryPreset, customExpiry)

  return (
    <>
      <SheetBody>
        <TriageFields
          scope={scope}
          onScopeChange={changeScope}
          scopeOptions={scopeOptions}
          status={status}
          onStatusChange={setStatus}
          expiryPreset={expiryPreset}
          onExpiryPresetChange={setExpiryPreset}
          customExpiry={customExpiry}
          onCustomExpiryChange={setCustomExpiry}
          note={note}
          onNoteChange={setNote}
        />
      </SheetBody>
      <SheetFooter
        summary={
          <Text truncate>
            {scopeLabel} · {statusLabel(status)}
            {expText ? ` · ${expText}` : ""}
          </Text>
        }
      >
        <Button size="sm" variant="outline" onClick={onDone}>
          Cancel
        </Button>
        <Button size="sm" onClick={() => save.mutate()} loading={save.isPending} disabled={invalidCustomExpiry}>
          Save triage
        </Button>
      </SheetFooter>
    </>
  )
}

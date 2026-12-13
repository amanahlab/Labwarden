import { Fragment, useMemo, useState } from "react"
import { Link } from "react-router"
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Badge, Box, Button, Checkbox, HStack, IconButton, Link as CLink, Skeleton, Stack, Table, Text } from "@chakra-ui/react"
import { LuChevronDown, LuChevronRight, LuDownload, LuServer, LuShieldCheck } from "react-icons/lu"
import {
  api,
  qs,
  TRIAGE_STATUSES,
  type FindingRow,
  type GroupRow,
  type HostVulnRow,
  type List,
  type LocationRow,
  type PackageRemediationRow,
  type Summary,
  type TriageRule,
  type TriageStatus,
  type VulnRow,
} from "@/lib/api"
import { ago, dateTime, num, pct, splitList, statusLabel } from "@/lib/format"
import {
  EXPIRY_FILTER_OPTIONS,
  SCOPE_FILTER_OPTIONS,
  TRIAGE_STATUS_FILTER_OPTIONS,
  decodeScope,
  expirySummary,
  expiryToISO,
  todayUTCDate,
} from "@/lib/triage"
import { useParamsState } from "@/lib/useParamsState"
import { useSheet } from "@/lib/useSheet"
import {
  DataTable,
  Empty,
  ErrorBox,
  FilterBar,
  FixBadge,
  Header,
  KevBadge,
  LoadingRows,
  Mono,
  PageHeader,
  Pager,
  SearchInput,
  Select,
  SeverityBadge,
  SeverityCounts,
  SortHeader,
  Toolbar,
  TriageBadge,
  ViewTabs,
} from "@/components/common"
import { ClearFilters, KevToggle, SeverityChips } from "@/components/filters"
import { KindTag } from "@/components/KindTag"
import { Sheet, SheetBody, SheetFooter } from "@/components/Sheet"
import { DeleteTriageRuleButton, ExpiryBadge, ScopeBadge, TriageFields } from "@/components/triage"
import { Tooltip } from "@/components/ui/tooltip"
import { toaster } from "@/components/ui/toaster"
import { FIX_OPTIONS, STATUS_OPTIONS } from "@/lib/options"

const DEFAULTS = { view: "vulns", sort: "severity", order: "desc", status: "active", size: "25" }
const FILTER_KEYS = ["q", "severity", "fix", "kev", "group", "pkg_type", "status", "new_days", "pkg_name", "pkg_version", "host_id", "target_id", "location"]
const TRIAGE_FILTER_KEYS = ["q", "scope", "status", "expired", "group", "host_id"]
const TRIAGE_SORTS = new Set(["updated", "expiry", "severity", "vuln_id", "scope", "status"])
const PACKAGE_FIX_OPTIONS: [string, string][] = [["all", "Any fix state"], ...FIX_OPTIONS]

export function VulnerabilitiesPage() {
  const ps = useParamsState(DEFAULTS)
  const view = ps.get("view")
  const bulkSheet = useSheet("bulk-triage")
  const [selection, setSelection] = useState<{ key: string; ids: string[] }>({ key: "", ids: [] })

  const filters = {
    q: ps.get("q"),
    severity: ps.getList("severity"),
    fix: ps.get("fix"),
    kev: ps.get("kev") === "true",
    group: ps.get("group"),
    pkg_type: ps.get("pkg_type"),
    status: ps.get("status"),
    new_days: ps.get("new_days"),
    pkg_name: ps.get("pkg_name"),
    pkg_version: ps.get("pkg_version"),
    host_id: ps.get("host_id"),
    target_id: ps.get("target_id"),
    location: ps.get("location"),
  }
  const params = { ...filters, page: ps.page, size: ps.size, sort: ps.sort, order: ps.order }

  const rawStatus = ps.sp.get("status") ?? ""
  const triageStatus = TRIAGE_STATUSES.includes(rawStatus as TriageStatus) ? rawStatus : ""
  const triageSort = TRIAGE_SORTS.has(ps.sort) ? ps.sort : "updated"
  const triageFilters = {
    q: ps.get("q"),
    scope: ps.get("scope"),
    status: triageStatus,
    expired: ps.get("expired"),
    group: ps.get("group"),
    host_id: ps.get("host_id"),
  }
  const triageParams = { ...triageFilters, page: ps.page, size: ps.size, sort: triageSort, order: ps.order }

  const selectionKey = JSON.stringify({ view, filters, page: ps.page, size: ps.size })
  const selected = selection.key === selectionKey ? selection.ids : []
  const clearSelection = () => setSelection({ key: selectionKey, ids: [] })

  const groups = useQuery({ queryKey: ["groups"], queryFn: () => api.get<GroupRow[]>("/groups") })
  const summary = useQuery({ queryKey: ["summary"], queryFn: () => api.get<Summary>("/summary") })
  const vulns = useQuery({
    queryKey: ["vulns", params],
    queryFn: () => api.get<List<VulnRow>>("/vulnerabilities", params),
    enabled: view === "vulns",
    placeholderData: keepPreviousData,
  })
  const findings = useQuery({
    queryKey: ["findings", params],
    queryFn: () => api.get<List<FindingRow>>("/findings", params),
    enabled: view === "findings",
    placeholderData: keepPreviousData,
  })
  const hosts = useQuery({
    queryKey: ["vuln-hosts", params],
    queryFn: () => api.get<List<HostVulnRow>>("/findings/by-host", params),
    enabled: view === "hosts",
    placeholderData: keepPreviousData,
  })
  const locations = useQuery({
    queryKey: ["vuln-locations", params],
    queryFn: () => api.get<List<LocationRow>>("/findings/by-location", params),
    enabled: view === "locations",
    placeholderData: keepPreviousData,
  })
  const packages = useQuery({
    queryKey: ["vuln-packages", params],
    queryFn: () => api.get<List<PackageRemediationRow>>("/findings/by-package", params),
    enabled: view === "packages",
    placeholderData: keepPreviousData,
  })
  const triage = useQuery({
    queryKey: ["triage", triageParams],
    queryFn: () => api.get<List<TriageRule>>("/triage", triageParams),
    enabled: view === "triaged",
    placeholderData: keepPreviousData,
  })

  const q =
    view === "findings"
      ? findings
      : view === "hosts"
        ? hosts
        : view === "locations"
          ? locations
          : view === "packages"
            ? packages
            : view === "triaged"
              ? triage
              : vulns
  const activeFilterKeys = view === "triaged" ? TRIAGE_FILTER_KEYS : FILTER_KEYS
  const hasFilters = activeFilterKeys.some((k) => ps.sp.has(k))

  const toggleOne = (id: string, checked: boolean) => {
    setSelection((prev) => {
      const cur = prev.key === selectionKey ? prev.ids : []
      const ids = checked ? (cur.includes(id) ? cur : [...cur, id]) : cur.filter((x) => x !== id)
      return { key: selectionKey, ids }
    })
  }
  const toggleAll = (ids: string[], checked: boolean) => {
    setSelection((prev) => {
      const cur = prev.key === selectionKey ? prev.ids : []
      if (checked) {
        const next = new Set(cur)
        for (const id of ids) next.add(id)
        return { key: selectionKey, ids: [...next] }
      }
      const drop = new Set(ids)
      return { key: selectionKey, ids: cur.filter((id) => !drop.has(id)) }
    })
  }

  return (
    <>
      <PageHeader
        description={
          view === "triaged"
            ? "Active and expired triage rules across global, group, host and target scopes."
            : view === "packages"
              ? "Packages ranked by remediation impact — upgrade one package to resolve multiple findings."
              : "Every vulnerability Grype reported in the latest scan of each target."
        }
        actions={
          view !== "triaged" && (
            <Button asChild size="sm" variant="outline" bg="surface">
              <a
                href={`/api/v1/vulnerabilities/export.csv${qs({
                  ...filters,
                  fix: view === "packages" ? (filters.fix === "all" ? "" : filters.fix || "fixed") : filters.fix,
                  sort: ps.sort,
                  order: ps.order,
                })}`}
              >
                <LuDownload /> Export CSV
              </a>
            </Button>
          )
        }
      />

      <Toolbar
        views={
          <ViewTabs
            label="View"
            value={view}
            onChange={(v) =>
              ps.set({
                view: v,
                sort: v === "triaged" ? "updated" : null,
                order: null,
                ...(v !== "packages" && filters.fix === "all" ? { fix: null } : {}),
                ...(v === "triaged"
                  ? rawStatus === "active" || rawStatus === "all"
                    ? { status: null }
                    : {}
                  : { scope: null, expired: null }),
              })
            }
            // The summary counts open and acknowledged findings: the default of this list.
            items={[
              { value: "vulns", label: "By vulnerability", count: summary.data?.unique.total },
              { value: "findings", label: "By package instance", count: summary.data?.findings.total },
              { value: "hosts", label: "By host" },
              { value: "locations", label: "By location" },
              { value: "packages", label: "By package" },
              { value: "triaged", label: "Exceptions" },
            ]}
          />
        }
      >
        <SearchInput
          value={filters.q}
          onChange={(v) => ps.set({ q: v })}
          placeholder={view === "triaged" ? "CVE / GHSA, note, scope…" : "CVE / GHSA, package, host, description…"}
          w={{ base: "full", md: "96" }}
        />
      </Toolbar>

      {view === "triaged" ? (
        <FilterBar>
          <Select label="Scope" value={triageFilters.scope} onChange={(v) => ps.set({ scope: v })} options={SCOPE_FILTER_OPTIONS} placeholder="All scopes" w="36" />
          <Select
            label="Triage status"
            value={triageFilters.status || "all"}
            onChange={(v) => ps.set({ status: v === "all" ? null : v })}
            options={TRIAGE_STATUS_FILTER_OPTIONS}
            w="44"
          />
          <Select
            label="Expiration"
            value={triageFilters.expired}
            onChange={(v) => ps.set({ expired: v })}
            options={EXPIRY_FILTER_OPTIONS}
            placeholder="Any expiry"
            w="40"
          />
          <Select
            label="Group"
            value={triageFilters.group}
            onChange={(v) => ps.set({ group: v })}
            options={(groups.data ?? []).map((g) => g.name)}
            placeholder="All groups"
            w="36"
          />
          {triageFilters.host_id && (
            <Button size="xs" variant="subtle" onClick={() => ps.set({ host_id: null })}>
              Host #{triageFilters.host_id} ✕
            </Button>
          )}
          <ClearFilters show={hasFilters} onClear={() => ps.set(Object.fromEntries(TRIAGE_FILTER_KEYS.map((k) => [k, null])))} />
        </FilterBar>
      ) : (
        <FilterBar>
          <KevToggle value={filters.kev} onChange={(v) => ps.set({ kev: v ? "true" : null })} />
          <SeverityChips value={filters.severity} onChange={(v) => ps.set({ severity: v })} />
          <Select
            label="Fix state"
            value={filters.fix}
            onChange={(v) => ps.set({ fix: v })}
            options={view === "packages" ? PACKAGE_FIX_OPTIONS : FIX_OPTIONS}
            placeholder={view === "packages" ? "Fixed (default)" : "Any fix state"}
            w={view === "packages" ? "40" : "36"}
          />
          <Select label="Triage status" value={filters.status} onChange={(v) => ps.set({ status: v })} options={STATUS_OPTIONS} w="52" />
          <Select label="Group" value={filters.group} onChange={(v) => ps.set({ group: v })} options={(groups.data ?? []).map((g) => g.name)} placeholder="All groups" w="36" />
          <Select
            label="Ecosystem"
            value={filters.pkg_type}
            onChange={(v) => ps.set({ pkg_type: v })}
            options={(summary.data?.by_pkg_type ?? []).map((t) => t.name)}
            placeholder="All ecosystems"
            w="36"
          />
          <Select
            label="First seen"
            value={filters.new_days}
            onChange={(v) => ps.set({ new_days: v })}
            options={[
              ["7", "New in 7 days"],
              ["30", "New in 30 days"],
              ["90", "New in 90 days"],
            ]}
            placeholder="Any time"
            w="40"
          />
          {filters.pkg_name && (
            <Button size="xs" variant="subtle" maxW="sm" title={filters.pkg_name} onClick={() => ps.set({ pkg_name: null })}>
              <Text truncate>Package {filters.pkg_name}</Text> ✕
            </Button>
          )}
          {filters.pkg_version && (
            <Button size="xs" variant="subtle" maxW="sm" title={filters.pkg_version} onClick={() => ps.set({ pkg_version: null })}>
              <Text truncate>Version {filters.pkg_version}</Text> ✕
            </Button>
          )}
          {filters.host_id && (
            <Button size="xs" variant="subtle" onClick={() => ps.set({ host_id: null })}>
              Host #{filters.host_id} ✕
            </Button>
          )}
          {(filters.location || filters.target_id) && (
            <Button size="xs" variant="subtle" maxW="sm" title={filters.location} onClick={() => ps.set({ location: null, target_id: null })}>
              <Text truncate>{filters.location ? `Path ${filters.location}` : `Target #${filters.target_id}`}</Text> ✕
            </Button>
          )}
          <ClearFilters show={hasFilters} onClear={() => ps.set(Object.fromEntries(FILTER_KEYS.map((k) => [k, null])))} />
        </FilterBar>
      )}

      {view === "vulns" && selected.length > 0 && (
        <HStack justify="space-between" gap="3" px="3" py="2" mb="3" rounded="l2" borderWidth="1px" bg="bg.subtle" wrap="wrap">
          <Text textStyle="sm" fontWeight="medium" fontVariantNumeric="tabular-nums">
            {num(selected.length)} selected
          </Text>
          <HStack gap="2">
            <Button size="xs" onClick={bulkSheet.show}>
              Triage selected
            </Button>
            <Button size="xs" variant="ghost" onClick={clearSelection}>
              Clear selection
            </Button>
          </HStack>
        </HStack>
      )}

      {view === "packages" && !filters.fix && (
        <Text textStyle="xs" color="fg.muted" mb="3">
          Showing fixable package upgrades by default. Select &ldquo;Any fix state&rdquo; to include unfixable packages.
        </Text>
      )}

      {q.error && <ErrorBox error={q.error} />}
      {view === "findings" ? (
        <FindingTable ps={ps} data={findings.data} loading={findings.isPending} />
      ) : view === "hosts" ? (
        <HostVulnTable ps={ps} data={hosts.data} loading={hosts.isPending} />
      ) : view === "locations" ? (
        <LocationTable ps={ps} data={locations.data} loading={locations.isPending} />
      ) : view === "packages" ? (
        <PackageTable ps={ps} data={packages.data} loading={packages.isPending} fix={filters.fix} status={filters.status} />
      ) : view === "triaged" ? (
        <ExceptionsTable sort={triageSort} order={ps.order} onSort={ps.toggleSort} data={triage.data} loading={triage.isPending} />
      ) : (
        <VulnTable ps={ps} data={vulns.data} loading={vulns.isPending} selected={selected} onToggleOne={toggleOne} onToggleAll={toggleAll} />
      )}
      <Pager total={q.data?.total ?? 0} page={ps.page} size={ps.size} onPage={(p) => ps.set({ page: p })} onSize={(s) => ps.set({ size: s })} />

      <BulkTriageSheet
        open={bulkSheet.open}
        onClose={bulkSheet.hide}
        vulnIds={selected}
        groups={groups.data ?? []}
        currentGroup={filters.group}
        currentHostId={filters.host_id}
        onSuccess={() => {
          clearSelection()
          bulkSheet.hide()
        }}
      />
    </>
  )
}

type PS = ReturnType<typeof useParamsState>

// drill links to the package-instance view narrowed by patch, keeping every
// other filter so its count matches the row; sort and page reset because the
// columns differ.
function drill(ps: PS, patch: Record<string, string | number>) {
  const n = new URLSearchParams(ps.sp)
  for (const k of ["sort", "order", "page"]) n.delete(k)
  n.set("view", "findings")
  for (const [k, v] of Object.entries(patch)) n.set(k, String(v))
  return `?${n}`
}

function HostVulnTable({ ps, data, loading }: { ps: PS; data?: List<HostVulnRow>; loading: boolean }) {
  const sh = { sort: ps.sort, order: ps.order, onSort: ps.toggleSort }
  return (
    <DataTable minW="5xl">
      <Table.Header>
        <Table.Row>
          <SortHeader label="Host" k="host" {...sh} />
          <Header>Kind</Header>
          <SortHeader label="Group" k="group" {...sh} />
          <SortHeader label="Severity" k="severity" {...sh} />
          <SortHeader label="Vulns" k="vulns" textAlign="end" {...sh} />
          <SortHeader label="Instances" k="total" textAlign="end" {...sh} />
          <Header textAlign="end">KEV</Header>
          <SortHeader label="Max risk" k="risk" textAlign="end" {...sh} />
          <SortHeader label="First seen" k="first_seen" {...sh} />
        </Table.Row>
      </Table.Header>
      <Table.Body>
        {loading && <LoadingRows cols={9} />}
        {data?.items.map((h) => (
          <Table.Row key={h.host_id}>
            <Table.Cell>
              <HStack gap="1">
                <CLink asChild fontWeight="semibold">
                  <Link to={drill(ps, { host_id: h.host_id })}>{h.host_name}</Link>
                </CLink>
                <IconButton asChild size="2xs" variant="ghost" aria-label={`Open host ${h.host_name}`}>
                  <Link to={`/hosts/${h.host_id}`}>
                    <LuServer />
                  </Link>
                </IconButton>
              </HStack>
            </Table.Cell>
            <Table.Cell>
              <KindTag kind={h.kind} />
            </Table.Cell>
            <Table.Cell>
              <Badge variant="outline" size="sm">
                {h.group}
              </Badge>
            </Table.Cell>
            <Table.Cell>
              <SeverityCounts counts={h} />
            </Table.Cell>
            <Table.Cell textAlign="end" fontVariantNumeric="tabular-nums">
              {num(h.vulns)}
            </Table.Cell>
            <Table.Cell textAlign="end" fontVariantNumeric="tabular-nums">
              {num(h.total)}
            </Table.Cell>
            <Table.Cell textAlign="end" fontVariantNumeric="tabular-nums">
              {h.kev ? num(h.kev) : "—"}
            </Table.Cell>
            <Table.Cell textAlign="end" fontVariantNumeric="tabular-nums">
              {h.max_risk ? h.max_risk.toFixed(1) : "—"}
            </Table.Cell>
            <Table.Cell color="fg.muted" whiteSpace="nowrap">
              {ago(h.first_seen)}
            </Table.Cell>
          </Table.Row>
        ))}
        {data && data.items.length === 0 && (
          <Table.Row>
            <Table.Cell colSpan={9}>
              <Empty icon={<LuShieldCheck />} title="No hosts match" description="Try removing some filters." />
            </Table.Cell>
          </Table.Row>
        )}
      </Table.Body>
    </DataTable>
  )
}

function LocationTable({ ps, data, loading }: { ps: PS; data?: List<LocationRow>; loading: boolean }) {
  const sh = { sort: ps.sort, order: ps.order, onSort: ps.toggleSort }
  return (
    <DataTable minW="6xl">
      <Table.Header>
        <Table.Row>
          <SortHeader label="Location" k="location" {...sh} />
          <SortHeader label="Host / target" k="host" {...sh} />
          <Header>Packages</Header>
          <SortHeader label="Severity" k="severity" {...sh} />
          <SortHeader label="Vulns" k="vulns" textAlign="end" {...sh} />
          <SortHeader label="Instances" k="total" textAlign="end" {...sh} />
          <SortHeader label="Max risk" k="risk" textAlign="end" {...sh} />
          <SortHeader label="First seen" k="first_seen" {...sh} />
        </Table.Row>
      </Table.Header>
      <Table.Body>
        {loading && <LoadingRows cols={8} />}
        {data?.items.map((l) => (
          <Table.Row key={`${l.target_id}:${l.location}`}>
            <Table.Cell>
              {/* An empty path can't be expressed as a filter, so that row has no drill-down. */}
              {l.location ? (
                <CLink asChild title={l.location}>
                  <Link to={drill(ps, { host_id: l.host_id, target_id: l.target_id, location: l.location })}>
                    <Mono truncate maxW="80">
                      {l.location}
                    </Mono>
                  </Link>
                </CLink>
              ) : (
                <Text color="fg.muted">— (no path)</Text>
              )}
            </Table.Cell>
            <Table.Cell maxW="56">
              <Stack gap="0">
                <CLink asChild fontWeight="medium">
                  <Link to={`/hosts/${l.host_id}`}>{l.host_name}</Link>
                </CLink>
                <Text truncate textStyle="xs" color="fg.muted" title={l.target_name}>
                  {l.target_name}
                </Text>
              </Stack>
            </Table.Cell>
            <Table.Cell maxW="48">
              <Text truncate title={l.packages}>
                {l.packages}
              </Text>
            </Table.Cell>
            <Table.Cell>
              <SeverityCounts counts={l} />
            </Table.Cell>
            <Table.Cell textAlign="end" fontVariantNumeric="tabular-nums">
              {num(l.vulns)}
            </Table.Cell>
            <Table.Cell textAlign="end" fontVariantNumeric="tabular-nums">
              {num(l.total)}
            </Table.Cell>
            <Table.Cell textAlign="end" fontVariantNumeric="tabular-nums">
              {l.max_risk ? l.max_risk.toFixed(1) : "—"}
            </Table.Cell>
            <Table.Cell color="fg.muted" whiteSpace="nowrap">
              {ago(l.first_seen)}
            </Table.Cell>
          </Table.Row>
        ))}
        {data && data.items.length === 0 && (
          <Table.Row>
            <Table.Cell colSpan={8}>
              <Empty icon={<LuShieldCheck />} title="No locations match" description="Try removing some filters." />
            </Table.Cell>
          </Table.Row>
        )}
      </Table.Body>
    </DataTable>
  )
}

function PackageTable({
  ps,
  data,
  loading,
  fix,
  status,
}: {
  ps: PS
  data?: List<PackageRemediationRow>
  loading: boolean
  fix: string
  status: string
}) {
  const sh = { sort: ps.sort, order: ps.order, onSort: ps.toggleSort }
  const [expanded, setExpanded] = useState<Record<string, boolean>>({})
  const effectiveFix = fix === "all" ? "" : fix || "fixed"

  const toggleRow = (key: string) => {
    setExpanded((prev) => ({ ...prev, [key]: !prev[key] }))
  }

  const findingsHref = (r: PackageRemediationRow) =>
    `/vulnerabilities${qs({
      view: "findings",
      target_id: r.target_id,
      pkg_name: r.pkg_name,
      fix: effectiveFix,
      status: status && status !== "active" ? status : undefined,
    })}`

  return (
    <DataTable minW="5xl">
      <Table.Header>
        <Table.Row>
          <Header w="10" />
          <SortHeader label="Package" k="package" {...sh} />
          <SortHeader label="Upgrade to" k="fix" {...sh} />
          <SortHeader label="Host & Target" k="host" {...sh} />
          <SortHeader label="Severity" k="severity" {...sh} />
          <SortHeader label="CVEs" k="vulns" textAlign="end" {...sh} />
        </Table.Row>
      </Table.Header>
      <Table.Body>
        {loading && <LoadingRows cols={6} />}
        {data?.items.map((r) => {
          const rowKey = `${r.target_id}:${r.pkg_name}:${r.pkg_version}:${r.pkg_type}`
          const isExpanded = Boolean(expanded[rowKey])
          const href = findingsHref(r)
          return (
            <Fragment key={rowKey}>
              <Table.Row>
                <Table.Cell>
                  <IconButton
                    size="2xs"
                    variant="ghost"
                    aria-label={isExpanded ? `Collapse findings for ${r.pkg_name}` : `Expand findings for ${r.pkg_name}`}
                    aria-expanded={isExpanded}
                    onClick={() => toggleRow(rowKey)}
                  >
                    {isExpanded ? <LuChevronDown /> : <LuChevronRight />}
                  </IconButton>
                </Table.Cell>
                <Table.Cell maxW="72">
                  <Stack gap="0.5">
                    <HStack gap="2" minW="0">
                      <Text truncate fontWeight="semibold" title={r.pkg_name}>
                        {r.pkg_name}
                      </Text>
                      {r.pkg_type && (
                        <Badge variant="outline" size="sm" color="fg.muted" flexShrink={0}>
                          {r.pkg_type}
                        </Badge>
                      )}
                    </HStack>
                    {r.pkg_version && (
                      <Mono color="fg.muted" truncate maxW="64">
                        {r.pkg_version}
                      </Mono>
                    )}
                  </Stack>
                </Table.Cell>
                <Table.Cell maxW="56">
                  {r.fix_versions ? (
                    <Tooltip content={`Fixed in ${r.fix_versions}`}>
                      <Badge colorPalette="green" variant="subtle" size="sm" maxW="52">
                        <Mono truncate>{r.fix_versions}</Mono>
                      </Badge>
                    </Tooltip>
                  ) : (
                    <Text textStyle="xs" color="fg.muted">
                      Version unspecified
                    </Text>
                  )}
                </Table.Cell>
                <Table.Cell maxW="56">
                  <Stack gap="0">
                    <CLink asChild fontWeight="medium">
                      <Link to={`/hosts/${r.host_id}`}>{r.host_name}</Link>
                    </CLink>
                    <Text truncate textStyle="xs" color="fg.muted" title={r.target_name}>
                      {r.target_name}
                    </Text>
                  </Stack>
                </Table.Cell>
                <Table.Cell>
                  <HStack gap="2" align="center">
                    <SeverityCounts counts={r} />
                    {r.kev > 0 && <KevBadge count={r.kev} />}
                  </HStack>
                </Table.Cell>
                <Table.Cell textAlign="end" fontVariantNumeric="tabular-nums">
                  <CLink asChild fontWeight="medium">
                    <Link to={href}>{num(r.vulns)}</Link>
                  </CLink>
                </Table.Cell>
              </Table.Row>
              {isExpanded && <PackageFindingsRow row={r} fix={effectiveFix} status={status} allHref={href} />}
            </Fragment>
          )
        })}
        {data && data.items.length === 0 && (
          <Table.Row>
            <Table.Cell colSpan={6}>
              <Empty
                icon={<LuShieldCheck />}
                title="No packages match"
                description={fix === "" ? 'Try removing some filters or selecting "Any fix state".' : "Try removing some filters."}
              />
            </Table.Cell>
          </Table.Row>
        )}
      </Table.Body>
    </DataTable>
  )
}

function PackageFindingsRow({
  row,
  fix,
  status,
  allHref,
}: {
  row: PackageRemediationRow
  fix: string
  status: string
  allHref: string
}) {
  const q = useQuery({
    queryKey: ["pkg-findings", row.target_id, row.pkg_name, status, fix],
    queryFn: () =>
      api.get<List<FindingRow>>("/findings", {
        target_id: row.target_id,
        pkg_name: row.pkg_name,
        fix,
        status,
        size: 50,
      }),
  })

  return (
    <Table.Row bg="bg.subtle" _hover={{ bg: "bg.subtle" }}>
      <Table.Cell colSpan={6} py="3" ps="12" pe="4">
        {q.isPending ? (
          <Stack gap="2">
            <Skeleton h="4" maxW="xl" />
            <Skeleton h="4" maxW="lg" />
          </Stack>
        ) : q.error ? (
          <ErrorBox error={q.error} />
        ) : !q.data || q.data.items.length === 0 ? (
          <Text textStyle="xs" color="fg.muted">
            No matching findings.
          </Text>
        ) : (
          <Stack gap="1.5">
            {q.data.items.map((f) => (
              <Box
                key={f.id}
                display="grid"
                gridTemplateColumns={{ base: "1fr", md: "minmax(13rem, 1.4fr) 7rem minmax(9rem, 1fr) 8.5rem" }}
                gap="2"
                alignItems="center"
              >
                <HStack gap="2" minW="0">
                  <CLink asChild fontWeight="semibold" fontFamily="mono" textStyle="xs">
                    <Link to={`/vulnerabilities/${encodeURIComponent(f.vuln_id)}`}>{f.vuln_id}</Link>
                  </CLink>
                  {f.kev && <KevBadge />}
                </HStack>
                <Box>
                  <SeverityBadge severity={f.severity} />
                </Box>
                <Box>
                  <FixBadge state={f.fix_state} versions={f.fix_versions} />
                </Box>
                <Box>
                  <TriageBadge status={f.status} />
                </Box>
              </Box>
            ))}
            {q.data.total > q.data.items.length && (
              <Box pt="1">
                <CLink asChild textStyle="xs" fontWeight="medium">
                  <Link to={allHref}>View all findings ({num(q.data.total)})</Link>
                </CLink>
              </Box>
            )}
          </Stack>
        )}
      </Table.Cell>
    </Table.Row>
  )
}

function VulnTable({
  ps,
  data,
  loading,
  selected,
  onToggleOne,
  onToggleAll,
}: {
  ps: PS
  data?: List<VulnRow>
  loading: boolean
  selected: string[]
  onToggleOne: (id: string, checked: boolean) => void
  onToggleAll: (ids: string[], checked: boolean) => void
}) {
  const sh = { sort: ps.sort, order: ps.order, onSort: ps.toggleSort }
  const selectedSet = useMemo(() => new Set(selected), [selected])
  const pageIds = data?.items.map((v) => v.id) ?? []
  const selectedOnPage = pageIds.filter((id) => selectedSet.has(id)).length
  const allChecked: boolean | "indeterminate" =
    pageIds.length > 0 && selectedOnPage === pageIds.length ? true : selectedOnPage > 0 ? "indeterminate" : false

  return (
    <DataTable minW="5xl">
      <Table.Header>
        <Table.Row>
          <Table.ColumnHeader w="10">
            <Checkbox.Root size="sm" disabled={pageIds.length === 0} checked={allChecked} onCheckedChange={(e) => onToggleAll(pageIds, e.checked === true)}>
              <Checkbox.HiddenInput aria-label="Select all vulnerabilities on this page" />
              <Checkbox.Control>
                <Checkbox.Indicator />
              </Checkbox.Control>
            </Checkbox.Root>
          </Table.ColumnHeader>
          <SortHeader label="Vulnerability" k="id" {...sh} />
          <SortHeader label="Severity" k="severity" {...sh} />
          <SortHeader label="Packages" k="package" {...sh} />
          <SortHeader label="CVSS" k="cvss" textAlign="end" {...sh} />
          <SortHeader label="EPSS" k="epss" textAlign="end" {...sh} />
          <SortHeader label="Risk" k="risk" textAlign="end" {...sh} />
          <SortHeader label="Hosts" k="hosts" textAlign="end" {...sh} />
          <SortHeader label="Instances" k="instances" textAlign="end" {...sh} />
          <Header>Fix</Header>
          <SortHeader label="First seen" k="first_seen" {...sh} />
          <Header>Status</Header>
        </Table.Row>
      </Table.Header>
      <Table.Body>
        {loading && <LoadingRows cols={12} />}
        {data?.items.map((v) => {
          const isSelected = selectedSet.has(v.id)
          return (
            <Table.Row key={v.id} bg={isSelected ? "bg.subtle" : undefined}>
              <Table.Cell>
                <Checkbox.Root size="sm" checked={isSelected} onCheckedChange={(e) => onToggleOne(v.id, e.checked === true)}>
                  <Checkbox.HiddenInput aria-label={`Select ${v.id}`} />
                  <Checkbox.Control>
                    <Checkbox.Indicator />
                  </Checkbox.Control>
                </Checkbox.Root>
              </Table.Cell>
              <Table.Cell>
                <Stack gap="0.5">
                  <HStack gap="2">
                    <CLink asChild fontWeight="semibold" fontFamily="mono" textStyle="xs">
                      <Link to={`/vulnerabilities/${encodeURIComponent(v.id)}`}>{v.id}</Link>
                    </CLink>
                    {v.kev && <KevBadge />}
                  </HStack>
                  {v.aliases && (
                    <Text textStyle="xs" color="fg.muted" truncate maxW="56">
                      {splitList(v.aliases).filter((a) => a !== v.id).join(", ")}
                    </Text>
                  )}
                </Stack>
              </Table.Cell>
              <Table.Cell>
                <SeverityBadge severity={v.severity} />
              </Table.Cell>
              <Table.Cell maxW="56">
                <Text truncate title={v.packages}>
                  {v.packages}
                </Text>
              </Table.Cell>
              <Table.Cell textAlign="end" fontVariantNumeric="tabular-nums">
                {v.cvss ? v.cvss.toFixed(1) : "—"}
              </Table.Cell>
              <Table.Cell textAlign="end" fontVariantNumeric="tabular-nums" title={v.epss_pct ? `${pct(v.epss_pct)} percentile` : undefined}>
                {pct(v.epss)}
              </Table.Cell>
              <Table.Cell textAlign="end" fontVariantNumeric="tabular-nums">
                {v.risk ? v.risk.toFixed(1) : "—"}
              </Table.Cell>
              <Table.Cell textAlign="end" fontVariantNumeric="tabular-nums">
                {num(v.hosts)}
              </Table.Cell>
              <Table.Cell textAlign="end" fontVariantNumeric="tabular-nums">
                {num(v.instances)}
              </Table.Cell>
              <Table.Cell>{v.fixable ? <FixBadge state="fixed" /> : <FixBadge state="not-fixed" />}</Table.Cell>
              <Table.Cell color="fg.muted" whiteSpace="nowrap">
                {ago(v.first_seen)}
              </Table.Cell>
              <Table.Cell>
                <TriageBadge status={v.status} />
              </Table.Cell>
            </Table.Row>
          )
        })}
        {data && data.items.length === 0 && (
          <Table.Row>
            <Table.Cell colSpan={12}>
              <Empty icon={<LuShieldCheck />} title="No vulnerabilities match" description="Try removing some filters." />
            </Table.Cell>
          </Table.Row>
        )}
      </Table.Body>
    </DataTable>
  )
}

function ExceptionsTable({
  sort,
  order,
  onSort,
  data,
  loading,
}: {
  sort: string
  order: string
  onSort: (k: string) => void
  data?: List<TriageRule>
  loading: boolean
}) {
  const sh = { sort, order, onSort }
  return (
    <DataTable minW="5xl">
      <Table.Header>
        <Table.Row>
          <SortHeader label="Vulnerability" k="vuln_id" {...sh} />
          <SortHeader label="Severity" k="severity" {...sh} />
          <SortHeader label="Scope" k="scope" {...sh} />
          <SortHeader label="Status" k="status" {...sh} />
          <SortHeader label="Expires" k="expiry" {...sh} />
          <Header>Note</Header>
          <SortHeader label="Updated" k="updated" {...sh} />
          <Header w="12" textAlign="end" />
        </Table.Row>
      </Table.Header>
      <Table.Body>
        {loading && <LoadingRows cols={8} />}
        {data?.items.map((r) => (
          <Table.Row key={r.id}>
            <Table.Cell>
              <HStack gap="2">
                <CLink asChild fontWeight="semibold" fontFamily="mono" textStyle="xs">
                  <Link to={`/vulnerabilities/${encodeURIComponent(r.vuln_id)}`}>{r.vuln_id}</Link>
                </CLink>
                {r.kev && <KevBadge />}
              </HStack>
            </Table.Cell>
            <Table.Cell>
              <SeverityBadge severity={r.severity} />
            </Table.Cell>
            <Table.Cell maxW="64">
              <ScopeBadge scope={r.scope} label={r.scope_label} />
            </Table.Cell>
            <Table.Cell>
              <TriageBadge status={r.status} />
            </Table.Cell>
            <Table.Cell>
              <ExpiryBadge expiresAt={r.expires_at} expired={r.expired} />
            </Table.Cell>
            <Table.Cell maxW="64">
              {r.note ? (
                <Tooltip content={r.note}>
                  <Text truncate maxW="64">
                    {r.note}
                  </Text>
                </Tooltip>
              ) : (
                <Text as="span" color="fg.subtle">
                  —
                </Text>
              )}
            </Table.Cell>
            <Table.Cell color="fg.muted" whiteSpace="nowrap">
              <Tooltip content={dateTime(r.updated_at)}>
                <span>{ago(r.updated_at)}</span>
              </Tooltip>
            </Table.Cell>
            <Table.Cell textAlign="end">
              <DeleteTriageRuleButton rule={r} />
            </Table.Cell>
          </Table.Row>
        ))}
        {data && data.items.length === 0 && (
          <Table.Row>
            <Table.Cell colSpan={8}>
              <Empty
                icon={<LuShieldCheck />}
                title="No triage rules match"
                description="Triage a vulnerability from its detail page or using bulk selection."
              />
            </Table.Cell>
          </Table.Row>
        )}
      </Table.Body>
    </DataTable>
  )
}

function BulkTriageSheet({
  open,
  onClose,
  vulnIds,
  groups,
  currentGroup,
  currentHostId,
  onSuccess,
}: {
  open: boolean
  onClose: () => void
  vulnIds: string[]
  groups: GroupRow[]
  currentGroup: string
  currentHostId: string
  onSuccess: () => void
}) {
  return (
    <Sheet
      open={open}
      onClose={onClose}
      title={`Triage ${num(vulnIds.length)} ${vulnIds.length === 1 ? "vulnerability" : "vulnerabilities"}`}
      description="Apply the same triage status, scope and optional expiration to every selected vulnerability."
    >
      {open && (
        <BulkTriageForm
          vulnIds={vulnIds}
          groups={groups}
          currentGroup={currentGroup}
          currentHostId={currentHostId}
          onDone={onSuccess}
          onCancel={onClose}
        />
      )}
    </Sheet>
  )
}

function BulkTriageForm({
  vulnIds,
  groups,
  currentGroup,
  currentHostId,
  onDone,
  onCancel,
}: {
  vulnIds: string[]
  groups: GroupRow[]
  currentGroup: string
  currentHostId: string
  onDone: () => void
  onCancel: () => void
}) {
  const qc = useQueryClient()
  const [scope, setScope] = useState("global")
  const [status, setStatus] = useState<TriageStatus>("acknowledged")
  const [expiryPreset, setExpiryPreset] = useState("")
  const [customExpiry, setCustomExpiry] = useState("")
  const [note, setNote] = useState("")

  const scopeOptions = useMemo<[string, string][]>(() => {
    const opts = new Map<string, string>([["global", "All hosts"]])
    const groupNames = new Set(groups.map((g) => g.name).filter(Boolean))
    if (currentGroup) groupNames.add(currentGroup)
    for (const g of [...groupNames].sort((a, b) => a.localeCompare(b))) {
      opts.set(`group:${g}`, `Group: ${g}`)
    }
    if (currentHostId) {
      opts.set(`host:${currentHostId}`, `Host #${currentHostId}`)
    }
    return [...opts.entries()]
  }, [groups, currentGroup, currentHostId])

  const expiresAt = expiryToISO(expiryPreset, customExpiry)
  const invalidCustomExpiry = expiryPreset === "custom" && (!expiresAt || customExpiry < todayUTCDate())

  const save = useMutation({
    mutationFn: () =>
      api.post<{ applied: number; skipped: string[] }>("/triage", {
        vuln_ids: vulnIds,
        ...decodeScope(scope),
        status,
        note,
        expires_at: expiresAt,
      }),
    onSuccess: (res) => {
      toaster.create({
        type: "success",
        title: `Triaged ${num(res.applied)} ${res.applied === 1 ? "vulnerability" : "vulnerabilities"}`,
        description: res.skipped?.length ? `${num(res.skipped.length)} skipped` : undefined,
      })
      qc.invalidateQueries()
      onDone()
    },
    onError: (e) => toaster.create({ type: "error", title: "Could not apply bulk triage", description: (e as Error).message }),
  })

  const scopeLabel = scopeOptions.find(([k]) => k === scope)?.[1] ?? "All hosts"
  const expText = expirySummary(expiryPreset, customExpiry)

  return (
    <>
      <SheetBody>
        {vulnIds.length === 0 ? (
          <Text textStyle="sm" color="fg.muted">
            Select one or more vulnerabilities from the table first.
          </Text>
        ) : (
          <TriageFields
            scope={scope}
            onScopeChange={setScope}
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
        )}
      </SheetBody>
      <SheetFooter
        summary={
          <Text truncate>
            {num(vulnIds.length)} selected · {scopeLabel} · {statusLabel(status)}
            {expText ? ` · ${expText}` : ""}
          </Text>
        }
      >
        <Button size="sm" variant="outline" onClick={onCancel}>
          Cancel
        </Button>
        <Button size="sm" onClick={() => save.mutate()} loading={save.isPending} disabled={vulnIds.length === 0 || invalidCustomExpiry}>
          Apply triage
        </Button>
      </SheetFooter>
    </>
  )
}

export function FindingTable({ ps, data, loading, hideHost }: { ps: PS; data?: List<FindingRow>; loading: boolean; hideHost?: boolean }) {
  const sh = { sort: ps.sort, order: ps.order, onSort: ps.toggleSort }
  const cols = hideHost ? 9 : 10
  return (
    <DataTable minW="6xl">
      <Table.Header>
        <Table.Row>
          <SortHeader label="Vulnerability" k="vuln_id" {...sh} />
          <SortHeader label="Severity" k="severity" {...sh} />
          <SortHeader label="Package" k="package" {...sh} />
          <SortHeader label="Type" k="pkg_type" {...sh} />
          <SortHeader label="Fix" k="fix_state" {...sh} />
          <SortHeader label="EPSS" k="epss" textAlign="end" {...sh} />
          {!hideHost && <SortHeader label="Host" k="host" {...sh} />}
          <SortHeader label="Target" k="target" {...sh} />
          <SortHeader label="First seen" k="first_seen" {...sh} />
          <Header>Status</Header>
        </Table.Row>
      </Table.Header>
      <Table.Body>
        {loading && <LoadingRows cols={cols} />}
        {data?.items.map((f) => (
          <Table.Row key={f.id}>
            <Table.Cell>
              <HStack gap="2">
                <CLink asChild fontWeight="semibold" fontFamily="mono" textStyle="xs">
                  <Link to={`/vulnerabilities/${encodeURIComponent(f.vuln_id)}`}>{f.vuln_id}</Link>
                </CLink>
                {f.kev && <KevBadge />}
              </HStack>
            </Table.Cell>
            <Table.Cell>
              <SeverityBadge severity={f.severity} />
            </Table.Cell>
            <Table.Cell maxW="64">
              <Stack gap="0">
                <Text truncate fontWeight="medium" title={f.purl}>
                  {f.pkg_name}{" "}
                  <Text as="span" color="fg.muted" fontWeight="normal">
                    {f.pkg_version}
                  </Text>
                </Text>
                {f.location && (
                  <Mono color="fg.subtle" truncate maxW="64">
                    {f.location}
                  </Mono>
                )}
              </Stack>
            </Table.Cell>
            <Table.Cell color="fg.muted">{f.pkg_type}</Table.Cell>
            <Table.Cell>
              <FixBadge state={f.fix_state} versions={f.fix_versions} />
            </Table.Cell>
            <Table.Cell textAlign="end" fontVariantNumeric="tabular-nums">
              {pct(f.epss)}
            </Table.Cell>
            {!hideHost && (
              <Table.Cell>
                <CLink asChild>
                  <Link to={`/hosts/${f.host_id}`}>{f.host_name}</Link>
                </CLink>
              </Table.Cell>
            )}
            <Table.Cell maxW="48">
              <Text truncate title={f.target_name} color="fg.muted">
                {f.target_name}
              </Text>
            </Table.Cell>
            <Table.Cell color="fg.muted" whiteSpace="nowrap">
              {ago(f.first_seen)}
            </Table.Cell>
            <Table.Cell>
              <TriageBadge status={f.status} />
            </Table.Cell>
          </Table.Row>
        ))}
        {data && data.items.length === 0 && (
          <Table.Row>
            <Table.Cell colSpan={cols}>
              <Empty icon={<LuShieldCheck />} title="No findings match" description="Try removing some filters." />
            </Table.Cell>
          </Table.Row>
        )}
      </Table.Body>
    </DataTable>
  )
}

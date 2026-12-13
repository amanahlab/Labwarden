import { useCallback, useEffect, useState } from "react"
import { Link } from "react-router"
import { keepPreviousData, useQuery } from "@tanstack/react-query"
import { Alert, Badge, Box, Button, HStack, Input, Link as CLink, Stack, Table, Text } from "@chakra-ui/react"
import { LuPackage } from "react-icons/lu"
import { api, qs, type GroupRow, type HostRow, type List, type PackageInventoryRow, type PackageList } from "@/lib/api"
import { num } from "@/lib/format"
import { useParamsState } from "@/lib/useParamsState"
import {
  DataTable,
  Empty,
  ErrorBox,
  FilterBar,
  KevBadge,
  LoadingRows,
  Mono,
  PageHeader,
  Pager,
  SearchInput,
  Select,
  SeverityCounts,
  SortHeader,
  Toolbar,
} from "@/components/common"
import { ClearFilters, VulnerableToggle } from "@/components/filters"
import { Tooltip } from "@/components/ui/tooltip"

const DEFAULTS = { sort: "name", order: "asc", size: "25" }
const FILTER_KEYS = ["q", "name", "version", "pkg_type", "host_id", "target_id", "group", "vulnerable"]
const COLS = 4
const MAX_VISIBLE_TARGETS = 3

function packageRowKey(r: PackageInventoryRow): string {
  return `${r.name}\0${r.version}\0${r.pkg_type}\0${r.purl}`
}

function VersionInput({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const [draft, setDraft] = useState<{ base: string; value: string } | null>(null)
  const current = draft && draft.base === value ? draft.value : value

  useEffect(() => {
    if (current === value) return
    const t = setTimeout(() => {
      setDraft(null)
      onChange(current)
    }, 300)
    return () => clearTimeout(t)
  }, [current, value, onChange])

  return (
    <Input
      size="sm"
      bg="surface"
      fontFamily="mono"
      w={{ base: "full", md: "44" }}
      value={current}
      placeholder="Exact version"
      aria-label="Exact version"
      onChange={(e) => setDraft({ base: value, value: e.currentTarget.value })}
    />
  )
}

function TargetsCell({ row, expanded, onToggle }: { row: PackageInventoryRow; expanded: boolean; onToggle: () => void }) {
  const targets = row.targets ?? []
  if (targets.length === 0) {
    return (
      <Text as="span" color="fg.subtle">
        —
      </Text>
    )
  }
  const hidden = targets.length - MAX_VISIBLE_TARGETS
  const shown = expanded ? targets : targets.slice(0, MAX_VISIBLE_TARGETS)

  return (
    <Stack gap="1" align="start">
      {shown.map((t, i) => (
        <Stack key={`${t.id}:${t.location}:${i}`} gap="0" minW="0">
          <Tooltip content={t.location ? `${t.host_name} · ${t.name} — ${t.location}` : `${t.host_name} · ${t.name}`}>
            <Text textStyle="sm" truncate maxW="72">
              <CLink asChild fontWeight="medium">
                <Link to={`/hosts/${t.host_id}`}>{t.host_name}</Link>
              </CLink>
              <Text as="span" color="fg.muted">
                {" · "}
                {t.name}
              </Text>
            </Text>
          </Tooltip>
          {expanded && t.location && (
            <Mono color="fg.muted" truncate maxW="72">
              {t.location}
            </Mono>
          )}
        </Stack>
      ))}
      {hidden > 0 && (
        <Button size="2xs" variant="ghost" color="fg.muted" px="1" h="5" onClick={onToggle} aria-expanded={expanded}>
          {expanded ? "Show fewer" : `+${num(hidden)} more`}
        </Button>
      )}
    </Stack>
  )
}

function PackageFindingsCell({ row, scope }: { row: PackageInventoryRow; scope: { host_id?: string; target_id?: string; group?: string } }) {
  if (row.total === 0) {
    return (
      <Text as="span" textStyle="xs" color="fg.muted" fontVariantNumeric="tabular-nums">
        0
      </Text>
    )
  }
  const to = `/vulnerabilities${qs({
    view: "findings",
    pkg_name: row.name,
    pkg_version: row.version,
    pkg_type: row.pkg_type,
    host_id: scope.host_id,
    target_id: scope.target_id,
    group: scope.group,
  })}`
  const summary = `${num(row.total)} unique active ${row.total === 1 ? "CVE" : "CVEs"} for ${row.name}${row.version ? ` ${row.version}` : ""}${row.kev > 0 ? `, ${num(row.kev)} known exploited` : ""}`
  return (
    <Tooltip content={`${summary} — click to view finding instances`}>
      <Box
        asChild
        display="inline-flex"
        alignItems="center"
        gap="2"
        rounded="l1"
        transition="opacity 0.15s"
        _hover={{ opacity: 0.8 }}
        focusVisibleRing="outside"
      >
        <Link to={to} aria-label={summary}>
          <SeverityCounts counts={row} />
          {row.kev > 0 && <KevBadge count={row.kev} />}
        </Link>
      </Box>
    </Tooltip>
  )
}

export function InventoryPage() {
  const ps = useParamsState(DEFAULTS)
  const [expanded, setExpanded] = useState<Record<string, boolean>>({})
  const [resetGen, setResetGen] = useState(0)

  const filters = {
    q: ps.get("q"),
    name: ps.get("name"),
    version: ps.get("version"),
    pkg_type: ps.get("pkg_type"),
    host_id: ps.get("host_id"),
    target_id: ps.get("target_id"),
    group: ps.get("group"),
    vulnerable: ps.get("vulnerable") === "true",
  }
  const params = { ...filters, page: ps.page, size: ps.size, sort: ps.sort, order: ps.order }

  const packages = useQuery({
    queryKey: ["packages", params],
    queryFn: () => api.get<PackageList>("/packages", params),
    placeholderData: keepPreviousData,
    refetchInterval: (q) => ((q.state.data?.index_status?.pending ?? 0) > 0 ? 5_000 : false),
  })
  const pendingCount = packages.data?.index_status?.pending ?? 0
  const ecosystems = useQuery({
    queryKey: ["packages", "ecosystems", pendingCount],
    queryFn: () => api.get<string[]>("/packages/ecosystems"),
  })
  const groups = useQuery({
    queryKey: ["groups"],
    queryFn: () => api.get<GroupRow[]>("/groups"),
  })
  const hosts = useQuery({
    queryKey: ["hosts", "select"],
    queryFn: () => api.get<List<HostRow>>("/hosts", { size: 500 }),
  })

  const hasFilters = FILTER_KEYS.some((k) => ps.sp.has(k))
  const sh = { sort: ps.sort, order: ps.order, onSort: ps.toggleSort }
  const rows = packages.data?.items
  const indexStatus = packages.data?.index_status

  const { set: setParams } = ps
  const onVersionChange = useCallback((v: string) => setParams({ version: v }), [setParams])

  const toggleExpanded = (key: string) => {
    setExpanded((prev) => ({ ...prev, [key]: !prev[key] }))
  }

  return (
    <>
      <PageHeader description="Every software package cataloged across your hosts and containers — search by name or version even before a CVE is published." />

      {indexStatus && (indexStatus.pending > 0 || indexStatus.failed > 0) && (
        <Stack gap="2" mb="4">
          {indexStatus.pending > 0 && (
            <Alert.Root status="info" size="sm">
              <Alert.Indicator />
              <Alert.Title>
                Indexing {num(indexStatus.pending)} target {indexStatus.pending === 1 ? "SBOM" : "SBOMs"} in the background…
              </Alert.Title>
            </Alert.Root>
          )}
          {indexStatus.failed > 0 && (
            <Alert.Root status="warning" size="sm">
              <Alert.Indicator />
              <Alert.Title>
                {num(indexStatus.failed)} target {indexStatus.failed === 1 ? "SBOM" : "SBOMs"} failed to index. Check{" "}
                <CLink asChild>
                  <Link to="/logs">Logs</Link>
                </CLink>{" "}
                for details.
              </Alert.Title>
            </Alert.Root>
          )}
        </Stack>
      )}

      <Toolbar>
        <HStack gap="2" wrap="wrap" w={{ base: "full", md: "auto" }}>
          <SearchInput key={`q-${resetGen}`} value={filters.q} onChange={(v) => ps.set({ q: v })} placeholder="Package name, version, PURL, host…" w={{ base: "full", md: "80" }} />
          <VersionInput key={`v-${resetGen}`} value={filters.version} onChange={onVersionChange} />
        </HStack>
      </Toolbar>

      <FilterBar>
        <VulnerableToggle value={filters.vulnerable} onChange={(v) => ps.set({ vulnerable: v ? "true" : null })} />
        <Select
          label="Ecosystem"
          value={filters.pkg_type}
          onChange={(v) => ps.set({ pkg_type: v })}
          options={ecosystems.data ?? []}
          placeholder="All ecosystems"
          w="40"
        />
        <Select
          label="Group"
          value={filters.group}
          onChange={(v) => ps.set({ group: v })}
          options={(groups.data ?? []).map((g) => g.name)}
          placeholder="All groups"
          w="36"
        />
        <Select
          label="Host"
          value={filters.host_id}
          onChange={(v) => ps.set({ host_id: v })}
          options={(hosts.data?.items ?? []).map((h): [string, string] => [String(h.id), h.name])}
          placeholder="All hosts"
          w="44"
        />
        {filters.name && (
          <Button size="xs" variant="subtle" maxW="sm" title={filters.name} onClick={() => ps.set({ name: null })}>
            <Text truncate>Package {filters.name}</Text> ✕
          </Button>
        )}
        {filters.target_id && (
          <Button size="xs" variant="subtle" onClick={() => ps.set({ target_id: null })}>
            Target #{filters.target_id} ✕
          </Button>
        )}
        <ClearFilters
          show={hasFilters}
          onClear={() => {
            setResetGen((n) => n + 1)
            ps.set(Object.fromEntries(FILTER_KEYS.map((k) => [k, null])))
          }}
        />
      </FilterBar>

      {packages.error && <ErrorBox error={packages.error} />}
      <DataTable minW="5xl">
        <Table.Header>
          <Table.Row>
            <SortHeader label="Package" k="name" {...sh} />
            <SortHeader label="Version" k="version" {...sh} />
            <SortHeader label="Hosts & Targets" k="hosts" {...sh} />
            <SortHeader label="Findings" k="vulns" {...sh} />
          </Table.Row>
        </Table.Header>
        <Table.Body>
          {packages.isPending && <LoadingRows cols={COLS} />}
          {rows?.map((r) => {
            const key = packageRowKey(r)
            return (
              <Table.Row key={key}>
                <Table.Cell maxW="80">
                  <Stack gap="0.5" minW="0">
                    <HStack gap="2" minW="0">
                      <Mono fontWeight="semibold" truncate maxW="64">
                        {r.name}
                      </Mono>
                      {r.pkg_type && (
                        <Badge variant="outline" size="sm" color="fg.muted" flexShrink={0}>
                          {r.pkg_type}
                        </Badge>
                      )}
                    </HStack>
                    {r.purl && (
                      <Tooltip content={r.purl}>
                        <Box display="block" minW="0" maxW="80" truncate>
                          <Mono color="fg.muted">{r.purl}</Mono>
                        </Box>
                      </Tooltip>
                    )}
                  </Stack>
                </Table.Cell>
                <Table.Cell>
                  {r.version ? (
                    <Mono>{r.version}</Mono>
                  ) : (
                    <Text as="span" color="fg.subtle">
                      —
                    </Text>
                  )}
                </Table.Cell>
                <Table.Cell>
                  <TargetsCell row={r} expanded={Boolean(expanded[key])} onToggle={() => toggleExpanded(key)} />
                </Table.Cell>
                <Table.Cell>
                  <PackageFindingsCell row={r} scope={filters} />
                </Table.Cell>
              </Table.Row>
            )
          })}
          {rows && rows.length === 0 && (
            <Table.Row>
              <Table.Cell colSpan={COLS}>
                {hasFilters ? (
                  <Empty icon={<LuPackage />} title="No packages match" description="Loosen the filters." />
                ) : (
                  <Empty
                    icon={<LuPackage />}
                    title="No packages indexed yet"
                    description="Packages appear here as agents upload SBOMs for your hosts and containers."
                  />
                )}
              </Table.Cell>
            </Table.Row>
          )}
        </Table.Body>
      </DataTable>
      <Pager total={packages.data?.total ?? 0} page={ps.page} size={ps.size} onPage={(p) => ps.set({ page: p })} onSize={(s) => ps.set({ size: s })} />
    </>
  )
}

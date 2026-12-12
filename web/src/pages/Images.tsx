import { Link } from "react-router"
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Button, Link as CLink, Stack, Table, Text } from "@chakra-ui/react"
import { LuContainer, LuRefreshCw } from "react-icons/lu"
import { api, ApiError, type ImageRow, type List, type SystemInfo } from "@/lib/api"
import { ago, dateTime, num } from "@/lib/format"
import { useParamsState } from "@/lib/useParamsState"
import { DataTable, Empty, ErrorBox, FilterBar, Header, LoadingRows, Mono, PageHeader, Pager, SearchInput, Select, SortHeader, Toolbar } from "@/components/common"
import { ClearFilters, KevToggle, SeverityChips, VulnerableToggle } from "@/components/filters"
import { BuiltCell, DigestCell, ImageFindingsCell, NewestCell, StatusCell } from "@/components/images"
import { IMAGE_STATUS_OPTIONS, imageRowKey } from "@/lib/images"
import { toaster } from "@/components/ui/toaster"
import { Tooltip } from "@/components/ui/tooltip"

const DEFAULTS = { sort: "name", order: "asc", size: "25" }
const FILTER_KEYS = ["q", "host", "registry", "status", "severity", "kev", "vulnerable"]
const COLS = 9

export function ImagesPage() {
  const ps = useParamsState(DEFAULTS)
  const filters = {
    q: ps.get("q"),
    host: ps.get("host"),
    registry: ps.get("registry"),
    status: ps.get("status"),
    severity: ps.getList("severity"),
    kev: ps.get("kev") === "true",
    vulnerable: ps.get("vulnerable") === "true",
  }
  const params = { ...filters, page: ps.page, size: ps.size, sort: ps.sort, order: ps.order }
  const system = useQuery({
    queryKey: ["system"],
    queryFn: () => api.get<SystemInfo>("/system"),
    refetchInterval: (q) => (q.state.data?.queue.image_checks ? 5_000 : 60_000),
  })
  const checking = (system.data?.queue.image_checks ?? 0) > 0
  const images = useQuery({
    // checking is in the key so the list is fetched once more when the last
    // check finishes, not left at the poll before it.
    queryKey: ["images", params, checking],
    queryFn: () => api.get<List<ImageRow>>("/images", params),
    placeholderData: keepPreviousData,
    // While checks run, their results arrive repository by repository.
    refetchInterval: checking ? 5_000 : false,
  })
  const hosts = useQuery({
    // Hosts that report containers, whatever their kind.
    queryKey: ["images", "hosts"],
    queryFn: () => api.get<{ id: number; name: string }[]>("/images/hosts"),
  })
  const registries = useQuery({ queryKey: ["images", "registries"], queryFn: () => api.get<string[]>("/images/registries") })
  const hasFilters = FILTER_KEYS.some((k) => ps.sp.has(k))
  const sh = { sort: ps.sort, order: ps.order, onSort: ps.toggleSort }
  const rows = images.data?.items

  return (
    <>
      <PageHeader
        description="The images your containers run, across every Docker host, and whether upstream has a newer build or version."
        actions={<CheckNow system={system.data} checking={checking} />}
      />
      <Toolbar>
        <SearchInput value={filters.q} onChange={(v) => ps.set({ q: v })} placeholder="Image, tag, container, host…" />
      </Toolbar>
      <FilterBar>
        <KevToggle value={filters.kev} onChange={(v) => ps.set({ kev: v ? "true" : null })} />
        <VulnerableToggle value={filters.vulnerable} onChange={(v) => ps.set({ vulnerable: v ? "true" : null })} />
        <SeverityChips value={filters.severity} onChange={(v) => ps.set({ severity: v })} />
        <Select
          label="Host"
          value={filters.host}
          onChange={(v) => ps.set({ host: v })}
          options={(hosts.data ?? []).map((h): [string, string] => [String(h.id), h.name])}
          placeholder="All hosts"
        />
        <Select label="Registry" value={filters.registry} onChange={(v) => ps.set({ registry: v })} options={registries.data ?? []} placeholder="All registries" />
        <Select label="Status" value={filters.status} onChange={(v) => ps.set({ status: v })} options={IMAGE_STATUS_OPTIONS} placeholder="Any status" />
        <ClearFilters show={hasFilters} onClear={() => ps.set(Object.fromEntries(FILTER_KEYS.map((k) => [k, null])))} />
      </FilterBar>

      {images.error && <ErrorBox error={images.error} />}
      <DataTable minW="7xl">
        <Table.Header>
          <Table.Row>
            <SortHeader label="Image" k="name" {...sh} />
            <SortHeader label="Tag" k="tag" {...sh} />
            <Header>Digest</Header>
            <SortHeader label="Hosts" k="hosts" {...sh} />
            <SortHeader label="Findings" k="severity" {...sh} />
            <SortHeader label="Status" k="status" {...sh} />
            <Header>Newest</Header>
            <SortHeader label="Built" k="created" {...sh} />
            <SortHeader label="First seen" k="first_seen" {...sh} />
          </Table.Row>
        </Table.Header>
        <Table.Body>
          {images.isPending && <LoadingRows cols={COLS} />}
          {rows?.map((r) => (
            <Table.Row key={imageRowKey(r)}>
              <Table.Cell>
                <Stack gap="0" minW="0">
                  <Tooltip content={r.repository || r.name}>
                    <Text fontWeight="semibold" truncate maxW="60">
                      {r.name}
                    </Text>
                  </Tooltip>
                  <Text textStyle="xs" color="fg.muted">
                    {num(r.containers)} container{r.containers === 1 ? "" : "s"}
                  </Text>
                </Stack>
              </Table.Cell>
              <Table.Cell>{r.tag ? <Mono>{r.tag}</Mono> : <Text color="fg.muted">—</Text>}</Table.Cell>
              <Table.Cell>
                <DigestCell row={r} />
              </Table.Cell>
              <Table.Cell>
                <Stack gap="1">
                  {r.hosts.map((h) => (
                    <Tooltip key={h.id} content={`${h.name} · ${h.containers.join(", ")}`}>
                      <Text textStyle="sm" truncate maxW="56">
                        <CLink asChild fontWeight="medium">
                          <Link to={`/hosts/${h.id}`}>{h.name}</Link>
                        </CLink>
                        <Text as="span" color="fg.muted">
                          {" · "}
                          {h.containers.join(", ")}
                        </Text>
                      </Text>
                    </Tooltip>
                  ))}
                </Stack>
              </Table.Cell>
              <Table.Cell>
                <ImageFindingsCell row={r} />
              </Table.Cell>
              <Table.Cell>
                <StatusCell row={r} />
              </Table.Cell>
              <Table.Cell>
                <NewestCell row={r} />
              </Table.Cell>
              <Table.Cell color="fg.muted" whiteSpace="nowrap">
                <BuiltCell row={r} />
              </Table.Cell>
              <Table.Cell color="fg.muted" whiteSpace="nowrap">
                <Tooltip content={dateTime(r.first_seen)}>
                  <span>{ago(r.first_seen)}</span>
                </Tooltip>
              </Table.Cell>
            </Table.Row>
          ))}
          {rows && rows.length === 0 && (
            <Table.Row>
              <Table.Cell colSpan={COLS}>
                {hasFilters ? (
                  <Empty icon={<LuContainer />} title="No images match" description="Loosen the filters." />
                ) : (
                  <Empty
                    icon={<LuContainer />}
                    title="No running containers reported yet"
                    description="Docker agents from version 3.1 list their running containers at the end of each run."
                  />
                )}
              </Table.Cell>
            </Table.Row>
          )}
        </Table.Body>
      </DataTable>
      <Pager total={images.data?.total ?? 0} page={ps.page} size={ps.size} onPage={(p) => ps.set({ page: p })} onSize={(s) => ps.set({ size: s })} />
    </>
  )
}

// Queues a check of every running image. Each repository is one tag list and
// one HEAD per running tag; Docker Hub does not count HEADs as pulls.
function CheckNow({ system, checking }: { system?: SystemInfo; checking: boolean }) {
  const qc = useQueryClient()
  const ic = system?.image_check
  const check = useMutation({
    mutationFn: () => api.post("/images/check"),
    onSuccess: () => toaster.create({ type: "info", title: "Image check queued", description: "Results arrive image by image." }),
    onError: (e) =>
      e instanceof ApiError && e.status === 409
        ? toaster.create({ type: "info", title: "An image check is already queued" })
        : toaster.create({ type: "error", title: "Could not queue the image check", description: (e as Error).message }),
    // A quick check can finish before the queue count is fetched, so the
    // list is refreshed once that count is in, whatever it says.
    onSettled: async () => {
      await qc.invalidateQueries({ queryKey: ["system"] })
      await qc.invalidateQueries({ queryKey: ["images"] })
    },
  })
  if (!ic) return null
  if (!ic.enabled)
    return (
      <Text textStyle="xs" color="fg.muted">
        Update checks are off (LABWARDEN_IMAGE_CHECK=false)
      </Text>
    )
  return (
    <>
      <Text textStyle="xs" color="fg.muted" whiteSpace="nowrap">
        {checking ? "Checking…" : `Last check ${ago(ic.last_checked)}`}
      </Text>
      <Button size="xs" variant="outline" loading={check.isPending} disabled={checking} onClick={() => check.mutate()}>
        <LuRefreshCw /> Check now
      </Button>
    </>
  )
}

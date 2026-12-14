import { useEffect, useState, type ReactNode } from "react"
import { Link as RouterLink } from "react-router"
import {
  Alert,
  Badge,
  Box,
  ButtonGroup,
  Card,
  Clipboard,
  EmptyState,
  Flex,
  HStack,
  IconButton,
  Input,
  InputGroup,
  LinkBox,
  LinkOverlay,
  NativeSelect,
  Pagination,
  SegmentGroup,
  Skeleton,
  Stack,
  Table,
  Text,
} from "@chakra-ui/react"
import {
  LuArrowDown,
  LuArrowUp,
  LuArrowUpDown,
  LuChevronLeft,
  LuChevronRight,
  LuCircleCheck,
  LuCircleAlert,
  LuClock,
  LuEyeOff,
  LuInbox,
  LuSearch,
  LuShieldCheck,
  LuEye,
  LuBan,
} from "react-icons/lu"
import { Tooltip } from "@/components/ui/tooltip"
import { BRAND, SEVERITY_COLORS } from "@/theme"
import type { Counts, EOLInfo, HostStatus, Severity, TriageStatus } from "@/lib/api"
import { num, statusLabel } from "@/lib/format"

// The page's one-line description and its actions. The title itself is in the
// top bar (route handle.title, see Layout).
export function PageHeader(props: { description?: ReactNode; actions?: ReactNode }) {
  return (
    <Flex align={{ base: "start", md: "center" }} justify="space-between" gap="4" mb="5" direction={{ base: "column", md: "row" }}>
      <Text color="fg.muted" textStyle="sm">
        {props.description}
      </Text>
      {props.actions && <HStack gap="2">{props.actions}</HStack>}
    </Flex>
  )
}

export function Panel(props: { title?: ReactNode; subtitle?: ReactNode; actions?: ReactNode; children: ReactNode; p?: string; minH?: string }) {
  return (
    <Card.Root variant="outline" bg="surface" size="sm" minH={props.minH}>
      {(props.title || props.actions) && (
        <Card.Header pb="0">
          <Flex justify="space-between" align="start" gap="3">
            <Box>
              <Card.Title textStyle="sm" fontWeight="semibold">
                {props.title}
              </Card.Title>
              {props.subtitle && (
                <Text textStyle="xs" color="fg.muted" mt="0.5">
                  {props.subtitle}
                </Text>
              )}
            </Box>
            {props.actions}
          </Flex>
        </Card.Header>
      )}
      <Card.Body p={props.p}>{props.children}</Card.Body>
    </Card.Root>
  )
}

export function SevDot({ severity, size = "2.5" }: { severity: Severity; size?: string }) {
  return <Box w={size} h={size} rounded="full" flexShrink={0} bg={SEVERITY_COLORS[severity] ?? SEVERITY_COLORS.Unknown} />
}

// Severity is never color-only: dot + text label.
export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <HStack gap="1.5" display="inline-flex" whiteSpace="nowrap">
      <SevDot severity={severity} />
      <Text as="span" textStyle="sm" fontWeight={severity === "Critical" || severity === "High" ? "semibold" : "normal"}>
        {severity}
      </Text>
    </HStack>
  )
}

// The logo's alert light, reused as the known-exploited marker. Always Signal,
// and only on neutral grounds (white, Ink, surface): never on red.
export function KevMark() {
  return (
    <svg width="1em" height="1em" viewBox="0 0 10 10" aria-hidden="true" style={{ flexShrink: 0 }}>
      <path fill={BRAND.signal} d="M5 0L10 5L5 10L0 5Z" />
    </svg>
  )
}

export function KevBadge({ count }: { count?: number } = {}) {
  const label = count && count > 1 ? `KEV ${num(count)}` : "KEV"
  const tip = count
    ? `${num(count)} finding${count === 1 ? "" : "s"} in CISA Known Exploited Vulnerabilities`
    : "Listed in CISA Known Exploited Vulnerabilities"
  return (
    <Tooltip content={tip}>
      <Badge colorPalette="gray" variant="solid" size="sm" gap="1" fontVariantNumeric="tabular-nums">
        <KevMark /> {label}
      </Badge>
    </Tooltip>
  )
}

const SEV_KEYS: [keyof Counts, Severity][] = [
  ["critical", "Critical"],
  ["high", "High"],
  ["medium", "Medium"],
  ["low", "Low"],
]

// Compact per-severity counts: a stacked bar (2px gaps) plus labelled numbers.
export function SeverityCounts({ counts, showBar = true }: { counts: Counts; showBar?: boolean }) {
  const total = SEV_KEYS.reduce((a, [k]) => a + (counts[k] as number), 0)
  return (
    <Stack gap="1" minW="40">
      <HStack gap="3" textStyle="xs" fontVariantNumeric="tabular-nums">
        {SEV_KEYS.map(([k, s]) => (
          <Tooltip key={k} content={`${num(counts[k] as number)} ${s}`}>
            <HStack gap="1" color={(counts[k] as number) ? "fg" : "fg.subtle"}>
              <SevDot severity={s} size="2" />
              <Text as="span">{num(counts[k] as number)}</Text>
              <Text as="span" color="fg.muted" srOnly>
                {s}
              </Text>
            </HStack>
          </Tooltip>
        ))}
      </HStack>
      {showBar && total > 0 && (
        <HStack gap="2px" h="1.5" w="full">
          {SEV_KEYS.filter(([k]) => (counts[k] as number) > 0).map(([k, s]) => (
            <Box key={k} h="full" rounded="sm" bg={SEVERITY_COLORS[s]} flexGrow={counts[k] as number} flexBasis="0" minW="2px" />
          ))}
        </HStack>
      )}
    </Stack>
  )
}

export type Segment = { label: string; value: number; color: string; to?: string }

// A proportional bar with 2 px gaps and a labelled legend under it: the colour
// is never the only carrier, every segment has its name and number.
export function SegmentBar({ segments }: { segments: Segment[] }) {
  const shown = segments.filter((s) => s.value > 0)
  return (
    <Stack gap="2.5">
      <HStack gap="2px" h="2" w="full" aria-hidden="true">
        {shown.length ? shown.map((s) => <Box key={s.label} h="full" rounded="full" bg={s.color} flexGrow={s.value} flexBasis="0" minW="1.5" />) : <Box h="full" w="full" rounded="full" bg="bg.emphasized" />}
      </HStack>
      <Flex wrap="wrap" columnGap="3" rowGap="1" textStyle="xs">
        {segments.map((s) => {
          const item = (
            <HStack gap="1.5" color={s.value ? "fg" : "fg.muted"}>
              <Box w="2" h="2" rounded="full" flexShrink={0} bg={s.color} />
              <Text as="span" color="fg.muted">
                {s.label}
              </Text>
              <Text as="span" fontWeight="medium" fontVariantNumeric="tabular-nums">
                {num(s.value)}
              </Text>
            </HStack>
          )
          return s.to ? (
            <Box asChild key={s.label} rounded="l1" _hover={{ textDecoration: "underline" }}>
              <RouterLink to={s.to}>{item}</RouterLink>
            </Box>
          ) : (
            <Box key={s.label}>{item}</Box>
          )
        })}
      </Flex>
    </Stack>
  )
}

// Headline number of the Overview: label, large figure with its unit, then a
// segment bar or any other detail. The label links the whole card; links
// inside (legend entries) stay clickable on top of it.
export function StatCard(props: { label: string; to: string; value: ReactNode; unit?: ReactNode; icon?: ReactNode; children?: ReactNode }) {
  return (
    <LinkBox asChild>
      <Card.Root variant="outline" bg="surface" size="sm" h="full" transition="border-color 0.15s" _hover={{ borderColor: "border.emphasized" }}>
        <Card.Body gap="3">
          <HStack justify="space-between" color="fg.muted">
            <LinkOverlay asChild textStyle="xs" fontWeight="medium" textTransform="uppercase" letterSpacing="wider">
              <RouterLink to={props.to}>{props.label}</RouterLink>
            </LinkOverlay>
            {props.icon}
          </HStack>
          <HStack align="baseline" gap="2">
            <Text textStyle="4xl" fontWeight="semibold" letterSpacing="-0.02em" lineHeight="1" fontVariantNumeric="tabular-nums">
              {props.value}
            </Text>
            {props.unit && (
              <Text textStyle="sm" color="fg.muted">
                {props.unit}
              </Text>
            )}
          </HStack>
          <Box mt="auto">{props.children}</Box>
        </Card.Body>
      </Card.Root>
    </LinkBox>
  )
}

const TRIAGE: Record<TriageStatus, { palette: string; icon: ReactNode }> = {
  // Yellow, not orange: orange on screen is the KEV diamond and nothing else.
  open: { palette: "yellow", icon: <LuCircleAlert /> },
  acknowledged: { palette: "blue", icon: <LuEye /> },
  ignored: { palette: "gray", icon: <LuEyeOff /> },
  false_positive: { palette: "gray", icon: <LuBan /> },
}

export function TriageBadge({ status }: { status: TriageStatus }) {
  const t = TRIAGE[status] ?? TRIAGE.open
  return (
    <Badge colorPalette={t.palette} variant="subtle" size="sm" gap="1">
      {t.icon}
      {statusLabel(status)}
    </Badge>
  )
}

const HOST_STATUS: Record<HostStatus, { palette: string; icon: ReactNode; label: string; hint: string }> = {
  ok: { palette: "green", icon: <LuCircleCheck />, label: "Healthy", hint: "Reporting on schedule" },
  stale: { palette: "yellow", icon: <LuClock />, label: "Stale", hint: "No report within 2.5× its scan interval" },
  failing: { palette: "red", icon: <LuCircleAlert />, label: "Failing", hint: "Last scan run reported an error" },
}

export function HostStatusBadge({ status }: { status: HostStatus }) {
  const s = HOST_STATUS[status] ?? HOST_STATUS.ok
  return (
    <Tooltip content={s.hint}>
      <Badge colorPalette={s.palette} variant="subtle" size="sm" gap="1">
        {s.icon}
        {s.label}
      </Badge>
    </Tooltip>
  )
}

export function EolBadge({ eol }: { eol?: EOLInfo }) {
  if (!eol || eol.state === "ok") return null
  const name = [eol.product, eol.cycle].filter(Boolean).join(" ")
  if (eol.state === "eol") {
    const tip = eol.eol_from
      ? `${name ? `${name} reached` : "Reached"} end of life on ${eol.eol_from}`
      : `${name ? `${name} has reached` : "Reached"} end of life`
    return (
      <Tooltip content={tip}>
        <Badge colorPalette="red" variant="subtle" size="sm" whiteSpace="nowrap">
          End of life
        </Badge>
      </Tooltip>
    )
  }
  const label = eol.days_left !== undefined ? `EOL in ${eol.days_left}d` : "EOL soon"
  const tip = eol.eol_from
    ? `${name ? `${name} reaches` : "Reaches"} end of life on ${eol.eol_from}`
    : `${name ? `${name} is` : "OS is"} approaching end of life`
  return (
    <Tooltip content={tip}>
      <Badge colorPalette="yellow" variant="subtle" size="sm" whiteSpace="nowrap">
        {label}
      </Badge>
    </Tooltip>
  )
}

export function FixBadge({ state, versions }: { state: string; versions?: string }) {
  if (state === "fixed")
    return (
      <Tooltip content={versions ? `Fixed in ${versions}` : "A fix is available"} disabled={!versions}>
        <Badge colorPalette="green" variant="subtle" size="sm" gap="1">
          <LuShieldCheck />
          {versions ? versions.split(",")[0] : "Fix available"}
        </Badge>
      </Tooltip>
    )
  const label = state === "not-fixed" ? "No fix" : state === "wont-fix" ? "Won't fix" : "Unknown"
  return (
    <Badge variant="outline" size="sm" color="fg.muted">
      {label}
    </Badge>
  )
}

export function SortHeader(props: {
  label: ReactNode
  k: string
  sort: string
  order: string
  onSort: (k: string) => void
  textAlign?: "start" | "end"
  w?: string
}) {
  const active = props.sort === props.k
  const Icon = !active ? LuArrowUpDown : props.order === "asc" ? LuArrowUp : LuArrowDown
  return (
    <Table.ColumnHeader
      w={props.w}
      textAlign={props.textAlign}
      cursor="pointer"
      userSelect="none"
      onClick={() => props.onSort(props.k)}
      aria-sort={active ? (props.order === "asc" ? "ascending" : "descending") : "none"}
      _hover={{ color: "fg" }}
      color={active ? "fg" : "fg.muted"}
      whiteSpace="nowrap"
    >
      <HStack gap="1" display="inline-flex">
        {props.label}
        <Box as={Icon} opacity={active ? 1 : 0.4} boxSize="3" />
      </HStack>
    </Table.ColumnHeader>
  )
}

export function Header({ children, ...rest }: { children?: ReactNode; textAlign?: "start" | "end"; w?: string }) {
  return (
    <Table.ColumnHeader color="fg.muted" whiteSpace="nowrap" {...rest}>
      {children}
    </Table.ColumnHeader>
  )
}

export function Pager(props: { total: number; page: number; size: number; onPage: (p: number) => void; onSize?: (s: number) => void }) {
  const { total, page, size } = props
  const from = total === 0 ? 0 : (page - 1) * size + 1
  const to = Math.min(total, page * size)
  return (
    <Flex justify="space-between" align="center" gap="3" pt="3" wrap="wrap">
      <HStack gap="3">
        <Text textStyle="sm" color="fg.muted" fontVariantNumeric="tabular-nums">
          {num(from)}–{num(to)} of {num(total)}
        </Text>
        {props.onSize && (
          <NativeSelect.Root size="xs" w="24">
            <NativeSelect.Field value={size} onChange={(e) => props.onSize!(Number(e.currentTarget.value))} aria-label="Rows per page">
              {[10, 25, 50, 100].map((n) => (
                <option key={n} value={n}>
                  {n} / page
                </option>
              ))}
            </NativeSelect.Field>
            <NativeSelect.Indicator />
          </NativeSelect.Root>
        )}
      </HStack>
      {total > size && (
        <Pagination.Root count={total} pageSize={size} page={page} siblingCount={1} onPageChange={(e) => props.onPage(e.page)}>
          <ButtonGroup variant="ghost" size="xs" attached={false}>
            <Pagination.PrevTrigger asChild>
              <IconButton aria-label="Previous page">
                <LuChevronLeft />
              </IconButton>
            </Pagination.PrevTrigger>
            <Pagination.Items
              render={(p) => (
                <IconButton variant={{ base: "ghost", _selected: "outline" }} aria-label={`Page ${p.value}`}>
                  {p.value}
                </IconButton>
              )}
            />
            <Pagination.NextTrigger asChild>
              <IconButton aria-label="Next page">
                <LuChevronRight />
              </IconButton>
            </Pagination.NextTrigger>
          </ButtonGroup>
        </Pagination.Root>
      )}
    </Flex>
  )
}

// Search box that commits after the user pauses typing.
export function SearchInput(props: { value: string; onChange: (v: string) => void; placeholder?: string; w?: object | string }) {
  const [v, setV] = useState(props.value)
  useEffect(() => setV(props.value), [props.value])
  useEffect(() => {
    if (v === props.value) return
    const t = setTimeout(() => props.onChange(v), 300)
    return () => clearTimeout(t)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [v])
  return (
    <InputGroup startElement={<LuSearch />} w={props.w ?? { base: "full", md: "72" }}>
      <Input size="sm" bg="surface" value={v} placeholder={props.placeholder ?? "Search…"} onChange={(e) => setV(e.currentTarget.value)} />
    </InputGroup>
  )
}

export function Select(props: {
  value: string
  onChange: (v: string) => void
  options: (string | [string, string])[]
  placeholder?: string
  label: string
  w?: string
}) {
  return (
    <NativeSelect.Root size="sm" w={props.w ?? "40"}>
      <NativeSelect.Field
        bg="surface"
        aria-label={props.label}
        value={props.value}
        onChange={(e) => props.onChange(e.currentTarget.value)}
      >
        {props.placeholder !== undefined && <option value="">{props.placeholder}</option>}
        {props.options.map((o) => {
          const [val, lab] = Array.isArray(o) ? o : [o, o]
          return (
            <option key={val} value={val}>
              {lab}
            </option>
          )
        })}
      </NativeSelect.Field>
      <NativeSelect.Indicator />
    </NativeSelect.Root>
  )
}

// Above a table: search on the left, the page's views on the right.
export function Toolbar({ children, views }: { children: ReactNode; views?: ReactNode }) {
  return (
    <Flex gap="3" align="center" justify="space-between" wrap="wrap" mb="3">
      {children}
      {views}
    </Flex>
  )
}

// The views of one list. A count is shown only where the API already has one.
export function ViewTabs(props: { value: string; onChange: (v: string) => void; items: { value: string; label: string; count?: number }[]; label: string }) {
  return (
    <Box maxW="full" overflowX="auto">
      <SegmentGroup.Root size="sm" value={props.value} onValueChange={(e) => e.value && props.onChange(e.value)} aria-label={props.label}>
        <SegmentGroup.Indicator />
        <SegmentGroup.Items
          items={props.items.map((i) => ({
            value: i.value,
            label:
              i.count === undefined ? (
                i.label
              ) : (
                <HStack gap="1.5">
                  {i.label}
                  <Text as="span" color="fg.muted" fontVariantNumeric="tabular-nums">
                    {num(i.count)}
                  </Text>
                </HStack>
              ),
          }))}
        />
      </SegmentGroup.Root>
    </Box>
  )
}

export function FilterBar({ children }: { children: ReactNode }) {
  return (
    <Flex gap="2" wrap="wrap" align="center" mb="4">
      {children}
    </Flex>
  )
}

export function Empty(props: { title: string; description?: ReactNode; icon?: ReactNode; action?: ReactNode }) {
  return (
    <EmptyState.Root size="sm">
      <EmptyState.Content>
        <EmptyState.Indicator>{props.icon ?? <LuInbox />}</EmptyState.Indicator>
        <Stack textAlign="center" gap="1">
          <EmptyState.Title>{props.title}</EmptyState.Title>
          {props.description && <EmptyState.Description>{props.description}</EmptyState.Description>}
        </Stack>
        {props.action}
      </EmptyState.Content>
    </EmptyState.Root>
  )
}

export function ErrorBox({ error }: { error: unknown }) {
  return (
    <Alert.Root status="error" variant="subtle" my="3">
      <Alert.Indicator />
      <Alert.Content>
        <Alert.Title>Request failed</Alert.Title>
        <Alert.Description>{error instanceof Error ? error.message : String(error)}</Alert.Description>
      </Alert.Content>
    </Alert.Root>
  )
}

export function LoadingRows({ cols, rows = 6 }: { cols: number; rows?: number }) {
  return (
    <>
      {Array.from({ length: rows }, (_, i) => (
        <Table.Row key={i}>
          {Array.from({ length: cols }, (_, j) => (
            <Table.Cell key={j}>
              <Skeleton h="4" />
            </Table.Cell>
          ))}
        </Table.Row>
      ))}
    </>
  )
}

export function Mono({ children, ...rest }: { children: ReactNode; color?: string; fontWeight?: string; truncate?: boolean; maxW?: string }) {
  return (
    <Text as="span" fontFamily="mono" textStyle="xs" {...rest}>
      {children}
    </Text>
  )
}

// Table shell. It has no frame of its own: it sits straight on the sheet or in
// a card, under a tinted header band, and scrolls sideways on small screens.
// "sm" is the dense size (findings, scans, logs); "md" suits short lists.
// Positioned, so visually hidden labels in the cells scroll with their row
// instead of widening the page.
export function DataTable({ children, minW = "4xl", size = "sm" }: { children: ReactNode; minW?: string; size?: "sm" | "md" }) {
  return (
    <Table.ScrollArea position="relative">
      <Table.Root
        size={size}
        interactive
        stickyHeader
        minW={minW}
        css={{
          "& thead th": { bg: "bg.muted", borderBottomWidth: "0" },
          "& thead th:first-of-type": { borderStartRadius: "l2" },
          "& thead th:last-of-type": { borderEndRadius: "l2" },
          "& :is(th, td):first-of-type": { ps: "3" },
          "& :is(th, td):last-of-type": { pe: "3" },
          "& tbody tr:last-of-type td": { borderBottomWidth: "0" },
        }}
      >
        {children}
      </Table.Root>
    </Table.ScrollArea>
  )
}

// Something to paste into a terminal or a file, with a copy button. Dark in
// both colour modes, like a terminal.
export function CodeBlock({ code }: { code: string }) {
  return (
    <Box position="relative" bg="gray.900" color="gray.100" rounded="l2" overflow="hidden">
      {/* The pre scrolls, so the copy button stays in its corner; its own ground keeps long lines from showing through. */}
      <Text as="pre" fontFamily="mono" textStyle="xs" whiteSpace="pre" p="4" pe="12" overflowX="auto">
        {code}
      </Text>
      <Clipboard.Root value={code} position="absolute" top="2" right="2">
        <Clipboard.Trigger asChild>
          <IconButton size="xs" variant="ghost" bg="gray.900" color="gray.300" _hover={{ bg: "gray.700" }} aria-label="Copy">
            <Clipboard.Indicator />
          </IconButton>
        </Clipboard.Trigger>
      </Clipboard.Root>
    </Box>
  )
}

// One numbered step of a written procedure.
export function Step({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <HStack align="start" gap="3">
      <Badge variant="solid" rounded="full" size="sm" mt="0.5">
        {n}
      </Badge>
      <Stack gap="2" flex="1" minW="0">
        <Text fontWeight="medium" textStyle="sm">
          {title}
        </Text>
        {children}
      </Stack>
    </HStack>
  )
}

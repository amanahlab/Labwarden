import { Link } from "react-router"
import { Badge, Box, Clipboard, HStack, IconButton, Link as CLink, Stack, Text } from "@chakra-ui/react"
import type { ImageRow, ImageStatus } from "@/lib/api"
import { ago, dateTime, num } from "@/lib/format"
import { IMAGE_STATUS } from "@/lib/images"
import { KevBadge, Mono, SeverityCounts } from "@/components/common"
import { Tooltip } from "@/components/ui/tooltip"

export function ImageStatusBadge({ status, checked }: { status: ImageStatus; checked?: string }) {
  const s = IMAGE_STATUS[status] ?? IMAGE_STATUS.unchecked
  const Icon = s.icon
  return (
    <Tooltip content={checked ? `${s.hint}. Checked ${ago(checked)}.` : s.hint}>
      {s.palette ? (
        <Badge colorPalette={s.palette} variant="subtle" size="sm" gap="1">
          <Icon />
          {s.label}
        </Badge>
      ) : (
        <Badge variant="outline" size="sm" gap="1" color="fg.muted">
          <Icon />
          {s.label}
        </Badge>
      )}
    </Tooltip>
  )
}

const DAY = 86_400_000

// Whole days from iso until now; undefined when unknown.
function daysSince(iso?: string): number | undefined {
  const t = iso ? Date.parse(iso) : NaN
  return Number.isNaN(t) ? undefined : Math.max(0, Math.floor((Date.now() - t) / DAY))
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`

// The badge, what kind of update is upstream, how old the running build is,
// and why the last check did not finish.
export function StatusCell({ row }: { row: ImageRow }) {
  const built = row.status === "outdated" ? daysSince(row.image_created) : undefined
  const waiting = row.status === "outdated" ? daysSince(row.update_since) : undefined
  const age = [
    built !== undefined && `running build ${plural(built, "day")} old`,
    // Under a day old it says nothing the badge does not: every row looks like that right after the first check.
    !!waiting && `update available for ${plural(waiting, "day")}`,
  ]
    .filter(Boolean)
    .join(" · ")
  return (
    <Stack gap="1" align="start" w="48">
      <HStack gap="1" wrap="wrap">
        <ImageStatusBadge status={row.status} checked={row.checked_at} />
        {row.drift && (
          <Tooltip content={`The tag ${row.tag} now points at ${row.upstream_digest}`}>
            <Badge variant="outline" size="sm">
              New build
            </Badge>
          </Tooltip>
        )}
      </HStack>
      {age && (
        <Tooltip content={[row.image_created && `Built ${dateTime(row.image_created)}`, row.update_since && `Update seen ${dateTime(row.update_since)}`].filter(Boolean).join(" · ")}>
          <Text textStyle="xs" color="fg.muted" whiteSpace="normal">
            {age[0].toUpperCase() + age.slice(1)}
          </Text>
        </Tooltip>
      )}
      {row.check_error && (
        <Tooltip content={row.check_error}>
          <Text textStyle="xs" color="fg.muted" truncate maxW="60">
            Last check: {row.check_error}
          </Text>
        </Tooltip>
      )}
    </Stack>
  )
}

// The newest version tag in the running major first: usually the safe
// update. A newer major is named apart.
export function NewestCell({ row }: { row: ImageRow }) {
  const major = row.newest_tag && row.newest_tag !== row.newest_in_major ? row.newest_tag : ""
  if (!row.newest_in_major && !major)
    return (
      <Text as="span" color="fg.subtle">
        —
      </Text>
    )
  return (
    <Stack gap="0">
      {row.newest_in_major && <Mono>{row.newest_in_major}</Mono>}
      {major && (
        <Text textStyle="xs" color="fg.muted" whiteSpace="nowrap">
          <Mono>{major}</Mono> new major
        </Text>
      )}
    </Stack>
  )
}

const short = (d: string) => d.replace(/^sha256:/, "").slice(0, 12)

// The registry digest the image was pulled at, or, for a local build, its
// image ID (muted: it means nothing outside that host).
export function DigestCell({ row }: { row: ImageRow }) {
  const value = row.digest || row.image_id
  const hint = row.digest ? value : `Image ID ${value}: not pulled from a registry`
  return (
    <HStack gap="1">
      <Tooltip content={hint}>
        <span>
          <Mono color={row.digest ? undefined : "fg.muted"}>{short(value)}</Mono>
        </span>
      </Tooltip>
      <Clipboard.Root value={value}>
        <Clipboard.Trigger asChild>
          <IconButton size="2xs" variant="ghost" color="fg.muted" aria-label={row.digest ? "Copy digest" : "Copy image ID"}>
            <Clipboard.Indicator />
          </IconButton>
        </Clipboard.Trigger>
      </Clipboard.Root>
    </HStack>
  )
}

export function BuiltCell({ row }: { row: ImageRow }) {
  if (!row.image_created) {
    return (
      <Tooltip content="The image carries no build date (reproducible builds stamp 1970)">
        <span>unknown</span>
      </Tooltip>
    )
  }
  return (
    <Tooltip content={dateTime(row.image_created)}>
      <span>{ago(row.image_created)}</span>
    </Tooltip>
  )
}

// Vulnerability summary for a running image, linked to its findings in
// Vulnerabilities. When scoped to a single host (hostId) or a single-host
// image, links straight to the matched target_id; multi-host images drill via q.
export function ImageFindingsCell({ row, hostId }: { row: ImageRow; hostId?: number }) {
  const hostTargetId = hostId !== undefined ? row.hosts.find((h) => h.id === hostId)?.target_id : undefined
  const targetId = hostTargetId || row.target_id

  if (targetId === 0 && row.total === 0) {
    return (
      <Tooltip content="No scanned target linked yet">
        <Text as="span" textStyle="xs" color="fg.subtle" whiteSpace="nowrap">
          Not scanned
        </Text>
      </Tooltip>
    )
  }

  const to =
    (hostId !== undefined || row.hosts.length <= 1) && targetId > 0
      ? `/vulnerabilities?view=findings&target_id=${targetId}`
      : `/vulnerabilities?view=findings&q=${encodeURIComponent(row.ref || row.name)}`

  if (row.total === 0) {
    return (
      <Tooltip content="0 active findings — view target findings">
        <CLink asChild textStyle="xs" color="fg.muted" fontVariantNumeric="tabular-nums">
          <Link to={to}>0</Link>
        </CLink>
      </Tooltip>
    )
  }

  return (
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
      <Link
        to={to}
        aria-label={`View ${num(row.total)} findings for ${row.name}${row.kev > 0 ? `, ${num(row.kev)} known exploited` : ""}`}
      >
        <SeverityCounts counts={row} />
        {row.kev > 0 && <KevBadge count={row.kev} />}
      </Link>
    </Box>
  )
}

import { Link } from "react-router"
import { useQuery } from "@tanstack/react-query"
import { Badge, Box, Button, HStack, Heading, Link as CLink, Skeleton, Stack, Table, Text } from "@chakra-ui/react"
import { LuArrowRight, LuGitCompareArrows } from "react-icons/lu"
import { api, type DiffFinding, type ScanDiff } from "@/lib/api"
import { ago, dateTime, num } from "@/lib/format"
import { DataTable, Empty, ErrorBox, FixBadge, Header, KevBadge, SeverityBadge } from "@/components/common"
import { Sheet, SheetBody, SheetFooter } from "@/components/Sheet"

export function ScanDiffSheet({ scanId, open, onClose }: { scanId: number; open: boolean; onClose: () => void }) {
  const q = useQuery({
    queryKey: ["scan-diff", scanId],
    queryFn: () => api.get<ScanDiff>(`/scans/${scanId}/diff`),
    enabled: open && scanId > 0,
  })

  const data = q.data
  const scan = data?.scan
  const added = data?.added ?? []
  const resolved = data?.resolved ?? []

  const title = scan ? `Scan of ${scan.target_name}` : "Scan diff"
  const description = scan ? (
    <Box as="span" display="inline-flex" alignItems="center" flexWrap="wrap" gap="2">
      <span>{scan.host_name}</span>
      <span aria-hidden="true">·</span>
      <span title={dateTime(scan.scanned_at)}>
        Scanned {ago(scan.scanned_at)} ({dateTime(scan.scanned_at)})
      </span>
      {scan.run_id === "" && (
        <Badge variant="outline" size="sm">
          Re-match
        </Badge>
      )}
    </Box>
  ) : undefined

  const newCount = data ? (data.available ? added.length : data.scan.new) : undefined
  const fixedCount = data ? (data.available ? resolved.length : data.scan.fixed) : undefined
  const summary =
    newCount !== undefined && fixedCount !== undefined
      ? `+${num(newCount)} new · −${num(fixedCount)} resolved`
      : undefined

  return (
    <Sheet open={open} onClose={onClose} size="lg" title={title} description={description}>
      <SheetBody>
        {q.isPending ? (
          <Stack gap="4">
            <Skeleton h="6" w="48" />
            <Skeleton h="32" rounded="l2" />
            <Skeleton h="6" w="48" />
            <Skeleton h="32" rounded="l2" />
          </Stack>
        ) : q.error ? (
          <ErrorBox error={q.error} />
        ) : data && !data.available ? (
          <Empty
            icon={<LuGitCompareArrows />}
            title="Diff not available"
            description={data.reason || "Detailed diff findings are not available for this scan."}
            action={
              <HStack gap="2" mt="1">
                <Badge colorPalette="yellow" variant="subtle" size="sm">
                  +{num(data.scan.new)} new
                </Badge>
                <Badge colorPalette="green" variant="subtle" size="sm">
                  −{num(data.scan.fixed)} resolved
                </Badge>
              </HStack>
            }
          />
        ) : data ? (
          <Stack gap="6">
            <DiffSection
              title="New findings"
              palette="yellow"
              items={added}
              emptyText="No new findings introduced in this scan."
            />
            <DiffSection
              title="Resolved findings"
              palette="green"
              items={resolved}
              emptyText="No findings resolved in this scan."
            />
          </Stack>
        ) : null}
      </SheetBody>
      <SheetFooter summary={summary}>
        <Button size="sm" variant="outline" onClick={onClose}>
          Close
        </Button>
        {scan && (
          <Button asChild size="sm">
            <Link to={`/vulnerabilities?view=findings&target_id=${scan.target_id}`}>
              Current findings <LuArrowRight />
            </Link>
          </Button>
        )}
      </SheetFooter>
    </Sheet>
  )
}

function DiffSection({
  title,
  palette,
  items,
  emptyText,
}: {
  title: string
  palette: "yellow" | "green"
  items: DiffFinding[]
  emptyText: string
}) {
  return (
    <Stack gap="2">
      <HStack gap="2">
        <Heading as="h3" size="sm">
          {title}
        </Heading>
        <Badge colorPalette={palette} variant="subtle" size="sm" fontVariantNumeric="tabular-nums">
          {num(items.length)}
        </Badge>
      </HStack>
      {items.length === 0 ? (
        <Text textStyle="sm" color="fg.muted">
          {emptyText}
        </Text>
      ) : (
        <DataTable minW="xl" size="sm">
          <Table.Header>
            <Table.Row>
              <Header>Vulnerability</Header>
              <Header>Severity</Header>
              <Header>Package</Header>
              <Header>Fix</Header>
              <Header>Location</Header>
            </Table.Row>
          </Table.Header>
          <Table.Body>
            {items.map((f, i) => (
              <Table.Row key={`${f.vuln_id}:${f.pkg_name}:${f.pkg_version}:${f.location}:${i}`}>
                <Table.Cell whiteSpace="nowrap">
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
                <Table.Cell maxW="48">
                  <Text truncate fontWeight="medium" title={`${f.pkg_name} ${f.pkg_version}`}>
                    {f.pkg_name}{" "}
                    <Text as="span" color="fg.muted" fontWeight="normal">
                      {f.pkg_version}
                    </Text>
                  </Text>
                </Table.Cell>
                <Table.Cell>
                  <FixBadge state={f.fix_state} versions={f.fix_versions} />
                </Table.Cell>
                <Table.Cell maxW="44">
                  {f.location ? (
                    <Text fontFamily="mono" textStyle="xs" color="fg.muted" truncate title={f.location}>
                      {f.location}
                    </Text>
                  ) : (
                    <Text color="fg.subtle">—</Text>
                  )}
                </Table.Cell>
              </Table.Row>
            ))}
          </Table.Body>
        </DataTable>
      )}
    </Stack>
  )
}

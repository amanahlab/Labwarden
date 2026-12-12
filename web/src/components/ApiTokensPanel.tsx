import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import {
  Alert,
  Badge,
  Button,
  Clipboard,
  CloseButton,
  Code,
  Dialog,
  HStack,
  IconButton,
  Input,
  Portal,
  Stack,
  Table,
  Text,
} from "@chakra-ui/react"
import { LuKeyRound, LuPlus, LuTrash2 } from "react-icons/lu"
import { api, type APIToken } from "@/lib/api"
import { ago, dateTime } from "@/lib/format"
import { Empty, ErrorBox, Header, LoadingRows, Mono, Panel, Select } from "@/components/common"
import { toaster } from "@/components/ui/toaster"

const API_TOKEN_TTL_OPTIONS: [string, string][] = [
  ["24", "Expires in 24 hours"],
  ["168", "Expires in 7 days"],
  ["720", "Expires in 30 days"],
  ["2160", "Expires in 90 days"],
  ["0", "Never expires"],
]

const onError = (title: string) => (e: unknown) => toaster.create({ type: "error", title, description: (e as Error).message })

function apiTokenState(t: APIToken): { label: string; palette: string } {
  if (t.revoked_at) return { label: "revoked", palette: "red" }
  if (t.expires_at && new Date(t.expires_at) <= new Date()) return { label: "expired", palette: "gray" }
  return { label: "active", palette: "green" }
}

function RevokeButton({ name, onConfirm }: { name: string; onConfirm: () => void }) {
  return (
    <Dialog.Root role="alertdialog" size="sm">
      <Dialog.Trigger asChild>
        <IconButton size="xs" variant="ghost" colorPalette="red" aria-label={`Revoke ${name}`}>
          <LuTrash2 />
        </IconButton>
      </Dialog.Trigger>
      <Portal>
        <Dialog.Backdrop />
        <Dialog.Positioner>
          <Dialog.Content>
            <Dialog.Header>
              <Dialog.Title>Revoke {name}?</Dialog.Title>
            </Dialog.Header>
            <Dialog.Body>
              <Text textStyle="sm">Any script or dashboard using this token will immediately receive 401 Unauthorized.</Text>
            </Dialog.Body>
            <Dialog.Footer>
              <Dialog.ActionTrigger asChild>
                <Button variant="outline" size="sm">
                  Cancel
                </Button>
              </Dialog.ActionTrigger>
              <Dialog.ActionTrigger asChild>
                <Button colorPalette="red" size="sm" onClick={onConfirm}>
                  Revoke
                </Button>
              </Dialog.ActionTrigger>
            </Dialog.Footer>
          </Dialog.Content>
        </Dialog.Positioner>
      </Portal>
    </Dialog.Root>
  )
}

export function ApiTokensPanel() {
  const qc = useQueryClient()
  const [name, setName] = useState("")
  const [ttl, setTTL] = useState("2160")
  const [created, setCreated] = useState<{ name: string; value: string } | null>(null)

  const tokens = useQuery({
    queryKey: ["api-tokens"],
    queryFn: () => api.get<APIToken[]>("/api-tokens"),
  })

  const create = useMutation({
    mutationFn: () => api.post<{ token: APIToken; value: string }>("/api-tokens", { name: name.trim(), ttl_hours: Number(ttl) }),
    onSuccess: (r) => {
      setCreated({ name: r.token.name, value: r.value })
      setName("")
      qc.invalidateQueries({ queryKey: ["api-tokens"] })
    },
    onError: onError("Could not create API token"),
  })

  const revoke = useMutation({
    mutationFn: (id: number) => api.del<{ ok: boolean }>(`/api-tokens/${id}`),
    onSuccess: () => {
      toaster.create({ type: "success", title: "API token revoked" })
      qc.invalidateQueries({ queryKey: ["api-tokens"] })
    },
    onError: onError("Could not revoke API token"),
  })

  return (
    <Panel
      title="Read-only API tokens"
      subtitle="For scripts, dashboards and integrations. Grants read-only GET access to vulnerability, host, image and scan data — cannot modify settings, triage or view secrets. Only a SHA-256 hash is stored."
    >
      <Stack gap="4">
        <HStack
          as="form"
          flexWrap="wrap"
          onSubmit={(e) => {
            e.preventDefault()
            if (name.trim()) create.mutate()
          }}
        >
          <Input
            size="sm"
            flex="1"
            minW="40"
            placeholder="Token name, e.g. Homepage widget"
            aria-label="Token name"
            value={name}
            maxLength={64}
            onChange={(e) => setName(e.currentTarget.value)}
          />
          <Select label="Expiry" value={ttl} onChange={setTTL} options={API_TOKEN_TTL_OPTIONS} w="44" />
          <Button size="sm" type="submit" loading={create.isPending} disabled={!name.trim()}>
            <LuPlus /> Create
          </Button>
        </HStack>
        {tokens.error && <ErrorBox error={tokens.error} />}
        {tokens.data && tokens.data.length === 0 ? (
          <Empty
            icon={<LuKeyRound />}
            title="No API tokens"
            description="Create a read-only token for scripts, Homepage widgets or metrics."
          />
        ) : (
          (tokens.isPending || (tokens.data && tokens.data.length > 0)) && (
            <Table.ScrollArea>
              <Table.Root size="sm">
                <Table.Header>
                  <Table.Row>
                    <Header>Name</Header>
                    <Header>Token</Header>
                    <Header>State</Header>
                    <Header>Expires</Header>
                    <Header>Last used</Header>
                    <Header>From</Header>
                    <Header />
                  </Table.Row>
                </Table.Header>
                <Table.Body>
                  {tokens.isPending ? (
                    <LoadingRows cols={7} rows={2} />
                  ) : (
                    tokens.data?.map((t) => {
                      const st = apiTokenState(t)
                      return (
                        <Table.Row key={t.id}>
                          <Table.Cell fontWeight="medium">{t.name}</Table.Cell>
                          <Table.Cell>
                            <Mono color="fg.muted">{t.prefix}…</Mono>
                          </Table.Cell>
                          <Table.Cell>
                            <Badge size="sm" colorPalette={st.palette}>
                              {st.label}
                            </Badge>
                          </Table.Cell>
                          <Table.Cell color="fg.muted" title={dateTime(t.expires_at)}>
                            {t.expires_at ? dateTime(t.expires_at) : "never"}
                          </Table.Cell>
                          <Table.Cell color="fg.muted" title={dateTime(t.last_used)}>
                            {ago(t.last_used)}
                          </Table.Cell>
                          <Table.Cell>
                            <Mono color="fg.muted">{t.last_ip || "—"}</Mono>
                          </Table.Cell>
                          <Table.Cell textAlign="end">
                            {!t.revoked_at && <RevokeButton name={t.name} onConfirm={() => revoke.mutate(t.id)} />}
                          </Table.Cell>
                        </Table.Row>
                      )
                    })
                  )}
                </Table.Body>
              </Table.Root>
            </Table.ScrollArea>
          )
        )}
      </Stack>
      <Dialog.Root open={!!created} onOpenChange={(e) => !e.open && setCreated(null)}>
        <Portal>
          <Dialog.Backdrop />
          <Dialog.Positioner>
            <Dialog.Content>
              <Dialog.Header>
                <Dialog.Title>API token “{created?.name}” created</Dialog.Title>
              </Dialog.Header>
              <Dialog.Body>
                <Stack gap="3">
                  <Alert.Root status="warning" size="sm">
                    <Alert.Indicator />
                    <Alert.Title>Copy it now. It will not be shown again.</Alert.Title>
                  </Alert.Root>
                  <Clipboard.Root value={created?.value ?? ""}>
                    <HStack>
                      <Input
                        readOnly
                        aria-label="API token value"
                        value={created?.value ?? ""}
                        fontFamily="mono"
                        size="sm"
                        onFocus={(e) => e.currentTarget.select()}
                      />
                      <Clipboard.Trigger asChild>
                        <Button size="sm" variant="outline">
                          <Clipboard.Indicator />
                          <Clipboard.CopyText />
                        </Button>
                      </Clipboard.Trigger>
                    </HStack>
                  </Clipboard.Root>
                  <Text textStyle="xs" color="fg.muted">
                    Send it with requests as <Code size="sm">Authorization: Bearer &lt;token&gt;</Code>.
                  </Text>
                </Stack>
              </Dialog.Body>
              <Dialog.Footer>
                <Button onClick={() => setCreated(null)}>Done</Button>
              </Dialog.Footer>
              <Dialog.CloseTrigger asChild>
                <CloseButton size="sm" />
              </Dialog.CloseTrigger>
            </Dialog.Content>
          </Dialog.Positioner>
        </Portal>
      </Dialog.Root>
    </Panel>
  )
}

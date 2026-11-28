import { useQuery } from "@tanstack/react-query"
import { api, type SystemInfo } from "@/lib/api"

// Whether a host's agent is older than the agent script this dashboard serves
// (agent_version in GET /system). Agents up to v0.3.0 numbered themselves 3.x;
// from v0.4.0 on they carry the LabWarden release version, so a 3.x agent is
// older than any 0.x/1.x/2.x one. Central scans report "server" and an
// unknown or unparseable version is never marked.
export function agentOutdated(hostVersion: string | undefined, currentVersion: string | undefined): boolean {
  if (!hostVersion || hostVersion === "server") return false
  const host = parse(hostVersion)
  const cur = parse(currentVersion)
  if (!host || !cur) return false
  if (host[0] >= 3 && cur[0] < 3) return true
  for (let i = 0; i < 3; i++) {
    if (host[i] !== cur[i]) return host[i] < cur[i]
  }
  return false
}

// "v1.2.3", "1.2.3-rc1" → [1, 2, 3]; anything else → null.
function parse(v: string | undefined): [number, number, number] | null {
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(v?.trim() ?? "")
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null
}

// How to bring a host's agent up to date, by host kind.
export function agentUpdateHint(kind: string): string {
  return kind === "docker" ? "Pull the current agent image (Settings → Connect a host)" : "Re-run the installer: Settings → Connect a host"
}

// The agent version this dashboard serves, from the shared /system query.
export function useCurrentAgentVersion(): string | undefined {
  const q = useQuery({ queryKey: ["system"], queryFn: () => api.get<SystemInfo>("/system") })
  return q.data?.agent_version
}

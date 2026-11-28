import { Badge } from "@chakra-ui/react"
import { LuCircleArrowUp } from "react-icons/lu"
import { agentOutdated, agentUpdateHint } from "@/lib/agentVersion"
import { Tooltip } from "@/components/ui/tooltip"

// Yellow, like an outdated image: "needs a look", never the KEV orange.
// Renders nothing unless the host's agent is older than the served one.
export function AgentOutdatedBadge({ version, kind, current }: { version: string; kind: string; current?: string }) {
  if (!agentOutdated(version, current)) return null
  return (
    <Tooltip content={`Agent ${version}; this dashboard serves ${current}. ${agentUpdateHint(kind)}.`}>
      <Badge colorPalette="yellow" variant="subtle" size="sm" gap="1" whiteSpace="nowrap">
        <LuCircleArrowUp />
        Agent outdated
      </Badge>
    </Tooltip>
  )
}

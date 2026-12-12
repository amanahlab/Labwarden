import { LuCircleAlert, LuCircleArrowUp, LuCircleCheck, LuCircleDashed, LuHammer, LuPin, LuSearchX } from "react-icons/lu"
import type { ImageRow, ImageStatus } from "@/lib/api"

// Yellow, not orange, for "needs a look": orange on screen is the KEV
// diamond only. The palette-less statuses are quiet outlines.
export const IMAGE_STATUS: Record<ImageStatus, { icon: typeof LuCircleArrowUp; label: string; hint: string; palette?: string }> = {
  outdated: { icon: LuCircleArrowUp, label: "Outdated", hint: "The tag points at a newer build upstream, or a newer version tag exists", palette: "yellow" },
  current: { icon: LuCircleCheck, label: "Up to date", hint: "The tag still points at this build upstream, and no newer version tag exists", palette: "green" },
  unchecked: {
    icon: LuCircleDashed,
    label: "Not checked",
    hint: "Not compared with upstream yet, or its registry is not on the allowlist (LABWARDEN_IMAGE_REGISTRIES)",
  },
  not_found: { icon: LuSearchX, label: "Not found upstream", hint: "The registry does not know this image, or it needs credentials" },
  error: { icon: LuCircleAlert, label: "Check failed", hint: "The registry could not be asked; the next check tries again", palette: "red" },
  pinned: { icon: LuPin, label: "Pinned", hint: "Started from a digest with no tag: it runs exactly that build" },
  local: { icon: LuHammer, label: "Local build", hint: "No registry digest: built on the host, or started from an image ID. There is no upstream to compare with" },
}

export const IMAGE_STATUS_OPTIONS: [string, string][] = Object.entries(IMAGE_STATUS).map(([k, s]) => [k, s.label])

export function imageRowKey(row: ImageRow): string {
  return `${row.repository}|${row.tag}|${row.pinned_digest}|${row.digest || row.image_id}`
}

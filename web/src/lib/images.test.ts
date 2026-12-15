import { describe, expect, it } from "vitest"
import type { ImageRow, ImageStatus } from "@/lib/api"
import { IMAGE_STATUS, IMAGE_STATUS_OPTIONS, imageRowKey } from "@/lib/images"

function baseRow(overrides: Partial<ImageRow> = {}): ImageRow {
  return {
    name: "nginx",
    repository: "docker.io/library/nginx",
    registry: "docker.io",
    tag: "1.27",
    ref: "docker.io/library/nginx:1.27",
    pinned_digest: "",
    digest: "sha256:aaa",
    image_id: "sha256:local1",
    image_created: "",
    status: "current",
    hosts: [],
    containers: 1,
    first_seen: "",
    last_seen: "",
    target_id: 1,
    vulns: 0,
    kev: 0,
    score: 0,
    upstream_digest: "",
    drift: false,
    newest_tag: "",
    newest_in_major: "",
    checked_at: "",
    check_error: "",
    update_since: "",
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    negligible: 0,
    unknown: 0,
    total: 0,
    fixable: 0,
    ...overrides,
  }
}

describe("imageRowKey", () => {
  it("uses digest when present and falls back to image_id for local builds", () => {
    expect(imageRowKey(baseRow())).toBe("docker.io/library/nginx|1.27||sha256:aaa")
    expect(imageRowKey(baseRow({ digest: "", image_id: "sha256:local9" }))).toBe(
      "docker.io/library/nginx|1.27||sha256:local9",
    )
    expect(imageRowKey(baseRow({ tag: "", pinned_digest: "sha256:pin1", digest: "sha256:pin1" }))).toBe(
      "docker.io/library/nginx||sha256:pin1|sha256:pin1",
    )
  })
})

describe("IMAGE_STATUS metadata", () => {
  it("defines labels and hints for every ImageStatus and mirrors IMAGE_STATUS_OPTIONS", () => {
    const statuses: ImageStatus[] = ["outdated", "current", "unchecked", "not_found", "error", "pinned", "local"]
    for (const s of statuses) {
      expect(IMAGE_STATUS[s].label.length).toBeGreaterThan(0)
      expect(IMAGE_STATUS[s].hint.length).toBeGreaterThan(0)
    }
    expect(IMAGE_STATUS_OPTIONS).toEqual(statuses.map((s) => [s, IMAGE_STATUS[s].label]))
  })
})

#!/usr/bin/env sh
# Run an npm command for docs/ inside the pinned node container.
# Usage:
#   scripts/docs.sh ci
#   scripts/docs.sh run build
#   scripts/docs.sh run dev      (exposes http://127.0.0.1:5173)
#   scripts/docs.sh run preview  (exposes http://127.0.0.1:4173)
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
NODE_IMAGE="node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5"
CACHE_DIR="${LABWARDEN_DOCS_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/labwarden-docs-npm}"
mkdir -p "$CACHE_DIR"

case "${1:-}:${2:-}" in
  run:dev)
    exec docker run --rm \
      --user "$(id -u):$(id -g)" \
      -p 127.0.0.1:5173:5173 \
      -v "$ROOT/docs:/docs" -w /docs \
      -v "$CACHE_DIR:/npm-cache" \
      -e HOME=/tmp \
      -e npm_config_cache=/npm-cache \
      -e DOCS_BASE="${DOCS_BASE:-/labwarden/}" \
      "$NODE_IMAGE" npm "$@"
    ;;
  run:preview)
    exec docker run --rm \
      --user "$(id -u):$(id -g)" \
      -p 127.0.0.1:4173:4173 \
      -v "$ROOT/docs:/docs" -w /docs \
      -v "$CACHE_DIR:/npm-cache" \
      -e HOME=/tmp \
      -e npm_config_cache=/npm-cache \
      -e DOCS_BASE="${DOCS_BASE:-/labwarden/}" \
      "$NODE_IMAGE" npm "$@"
    ;;
  *)
    exec docker run --rm \
      --user "$(id -u):$(id -g)" \
      -v "$ROOT/docs:/docs" -w /docs \
      -v "$CACHE_DIR:/npm-cache" \
      -e HOME=/tmp \
      -e npm_config_cache=/npm-cache \
      -e DOCS_BASE="${DOCS_BASE:-/labwarden/}" \
      "$NODE_IMAGE" npm "$@"
    ;;
esac

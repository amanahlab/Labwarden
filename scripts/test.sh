#!/usr/bin/env sh
# Unit tests and static checks, all inside containers.
# Usage: scripts/test.sh [go|web|vuln|shell]...   (no argument: every section)
# CI runs the sections as parallel jobs.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

_cov=""
_out=""
cleanup() {
  [ -n "$_cov" ] && rm -f "$_cov"
  [ -n "$_out" ] && rm -f "$_out"
  _cov=""
  _out=""
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

check_floor() { # check_floor <label> <got_pct> <min_pct>
  _lbl=$1 _got=$2 _min=$3
  if [ -z "$_got" ]; then
    echo "FAIL: could not parse $_lbl coverage" >&2
    exit 1
  fi
  echo "$_lbl statement coverage: ${_got}% (floor: ${_min}%)"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      echo "### $_lbl Coverage"
      echo ""
      echo "| Metric | Value | Floor |"
      echo "|---|---:|---:|"
      echo "| Statements | ${_got}% | ${_min}% |"
      echo ""
    } >>"$GITHUB_STEP_SUMMARY"
  fi
  awk -v got="$_got" -v min="$_min" 'BEGIN { exit (got + 0 < min + 0) ? 1 : 0 }' || {
    echo "FAIL: $_lbl coverage ${_got}% is below floor ${_min}%" >&2
    exit 1
  }
}

check_go() {
  echo "== go vet / test"
  scripts/go.sh vet ./...
  if [ "${LABWARDEN_COVERAGE:-0}" = "1" ]; then
    _cov=$(mktemp "$ROOT/.go-cover.XXXXXX")
    _cov_base=$(basename "$_cov")
    scripts/go.sh test -count=1 -coverpkg=./... -coverprofile="/src/$_cov_base" ./...
    _pct=$(scripts/go.sh tool cover -func="/src/$_cov_base" | awk '/^total:/ { sub(/%/, "", $NF); print $NF }')
    rm -f "$_cov"
    _cov=""
    check_floor "Go" "$_pct" "${GO_COVERAGE_MIN:-80}"
  else
    scripts/go.sh test -count=1 ./...
  fi
}

check_web() {
  echo "== web lint / test / build"
  # Reinstall when the lockfile is newer than the last install (npm writes
  # node_modules/.package-lock.json at the end of every install), e.g. after a
  # pull or branch switch that added a dependency.
  if [ ! -f web/node_modules/.package-lock.json ] ||
    [ -n "$(find web/package-lock.json -newer web/node_modules/.package-lock.json)" ]; then
    scripts/npm.sh ci --no-audit --no-fund
  fi
  scripts/npm.sh run lint
  if [ "${LABWARDEN_COVERAGE:-0}" = "1" ]; then
    _out=$(mktemp)
    if scripts/npm.sh run test:coverage >"$_out" 2>&1; then
      cat "$_out"
    else
      cat "$_out" >&2
      exit 1
    fi
    _pct=$(awk '/^Statements[[:space:]]*:/ { sub(/^.*:[[:space:]]*/, ""); sub(/%.*$/, ""); print; exit }' "$_out")
    rm -f "$_out"
    _out=""
    check_floor "Web" "$_pct" "${WEB_COVERAGE_MIN:-24}"
  else
    scripts/npm.sh test
  fi
  scripts/npm.sh run build
}

check_vuln() {
  echo "== known vulnerabilities in dependencies"
  scripts/go.sh run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./... # pinned; bump deliberately
  scripts/npm.sh audit --omit=dev --audit-level=high # reads the lockfile only
}

check_shell() {
  echo "== shell"
  docker run --rm -v "$ROOT:/mnt:ro" -w /mnt koalaman/shellcheck:stable -s sh -S warning \
    agent/labwarden-agent.sh agent/install.sh agent/docker/entrypoint.sh testbed/vm/entrypoint.sh scripts/*.sh
  for img in alpine:3.24 debian:12-slim; do
    docker run --rm -v "$ROOT:/mnt:ro" "$img" sh /mnt/scripts/agent-selftest.sh >/dev/null ||
      { docker run --rm -v "$ROOT:/mnt:ro" "$img" sh /mnt/scripts/agent-selftest.sh | grep -v '^ok'; exit 1; }
  done
  echo "agent and installer self-test passed (busybox, debian)"
}

[ $# -gt 0 ] || set -- go web vuln shell
for section; do
  case "$section" in
    go | web | vuln | shell) ;;
    *) echo "usage: scripts/test.sh [go|web|vuln|shell]..." >&2; exit 2 ;;
  esac
done
for section; do "check_$section"; done
echo "all checks passed"

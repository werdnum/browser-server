#!/usr/bin/env bash
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$PATH"

ENV_FILE="${BROWSER_SERVER_ENV_FILE:-$HOME/.config/browser-server/env}"
if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
fi

STATE_DIR="${BROWSER_SERVER_STATE_DIR:-$HOME/Library/Application Support/browser-server}"
FAIL_FILE="$STATE_DIR/watchdog.failures"
PORT="${UVICORN_PORT:-8000}"
HEALTH_URL="${BROWSER_SERVER_HEALTH_URL:-http://127.0.0.1:${PORT}/healthz}"
SERVICE_LABEL="${BROWSER_SERVER_LABEL:-dev.andrewgarrett.browser-server}"
TIMEOUT_SECONDS="${BROWSER_SERVER_WATCHDOG_TIMEOUT:-5}"
FAILURE_THRESHOLD="${BROWSER_SERVER_WATCHDOG_FAILURES:-2}"
MIN_FREE_MB="${BROWSER_SERVER_MIN_FREE_MB:-2048}"

mkdir -p "$STATE_DIR"

timestamp() {
  date -u +"%Y-%m-%dT%H:%M:%SZ"
}

check_disk_headroom() {
  if [[ "${MIN_FREE_MB}" -le 0 ]]; then
    return 0
  fi
  local avail_mb
  avail_mb="$(df -Pm "$HOME" 2>/dev/null | awk 'NR==2 {print $4}' || true)"
  if [[ -n "$avail_mb" && "$avail_mb" =~ ^[0-9]+$ && "$avail_mb" -lt "$MIN_FREE_MB" ]]; then
    echo "$(timestamp) browser-server-watchdog: WARNING low free disk space on $HOME (${avail_mb}MiB < ${MIN_FREE_MB}MiB)" >&2
  fi
}

kill_worker_browsers() {
  if [[ "${BROWSER_SERVER_SKIP_ORPHAN_CLEANUP:-0}" == "1" ]]; then
    return 0
  fi
  # Only target Chromium processes launched with a browser-server temp profile dir;
  # never touch a user's personal Google Chrome session.
  local pids
  pids="$(pgrep -f -- '--user-data-dir=.*/worker_[^/]*_profile_' 2>/dev/null || true)"
  if [[ -n "$pids" ]]; then
    echo "$(timestamp) browser-server-watchdog: killing wedged worker browser pid(s): $(echo "$pids" | tr '\n' ' ')"
    # shellcheck disable=SC2086
    kill -KILL $pids 2>/dev/null || true
  fi
}

kill_reparented_orphans() {
  if [[ "${BROWSER_SERVER_SKIP_ORPHAN_CLEANUP:-0}" == "1" ]]; then
    return 0
  fi
  # A browser-server worker Chrome whose parent became PID 1 was orphaned by a hard kill.
  local pids
  pids="$(pgrep -P 1 -f -- '--user-data-dir=.*/worker_[^/]*_profile_' 2>/dev/null || true)"
  if [[ -n "$pids" ]]; then
    echo "$(timestamp) browser-server-watchdog: cleaning reparented worker browser orphan(s): $(echo "$pids" | tr '\n' ' ')"
    # shellcheck disable=SC2086
    kill -KILL $pids 2>/dev/null || true
  fi
}

read_failures() {
  local raw
  raw="$(cat "$FAIL_FILE" 2>/dev/null || echo 0)"
  if [[ "$raw" =~ ^[0-9]+$ ]]; then
    echo "$raw"
  else
    echo 0
  fi
}

write_failures() {
  printf '%s\n' "$1" > "$FAIL_FILE" 2>/dev/null || true
}

check_disk_headroom

# Probe /healthz: curl -f fails on non-2xx (including 503 when browser-server reports
# consecutive launch timeouts) as well as connection errors and timeouts.
PROBE_OK=0
if HEALTH_BODY="$(curl -fsS --max-time "$TIMEOUT_SECONDS" "$HEALTH_URL" 2>/dev/null)"; then
  if [[ "$HEALTH_BODY" == *'"ok":true'* || "$HEALTH_BODY" == *'"ok": true'* ]]; then
    PROBE_OK=1
  fi
fi

if [[ "$PROBE_OK" -eq 1 ]]; then
  PREV_FAILURES="$(read_failures)"
  if [[ "$PREV_FAILURES" -gt 0 ]]; then
    echo "$(timestamp) browser-server-watchdog: recovered after ${PREV_FAILURES} failed probe(s)"
    write_failures 0
  fi
  kill_reparented_orphans
  exit 0
fi

FAILURES="$(( $(read_failures) + 1 ))"
write_failures "$FAILURES"
echo "$(timestamp) browser-server-watchdog: health probe failed (${FAILURES}/${FAILURE_THRESHOLD}) against ${HEALTH_URL}" >&2

if [[ "$FAILURES" -lt "$FAILURE_THRESHOLD" ]]; then
  exit 0
fi

echo "$(timestamp) browser-server-watchdog: restarting ${SERVICE_LABEL} after ${FAILURES} consecutive failed probes" >&2
kill_worker_browsers
launchctl kickstart -k "gui/$(id -u)/${SERVICE_LABEL}"
write_failures 0
echo "$(timestamp) browser-server-watchdog: restarted ${SERVICE_LABEL}"

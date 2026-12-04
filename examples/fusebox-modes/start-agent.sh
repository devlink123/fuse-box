#!/usr/bin/env bash
# Start fusebox-agent on the configured listen address if nothing is already bound.
# Does not kill an existing daemon or agent.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${DIR}/lib.sh"

fusebox_parse_cli "$@"
fusebox_load_config

LISTEN="${CFG_AGENT_LISTEN:-127.0.0.1:8765}"
HOST="${LISTEN%:*}"
PORT="${LISTEN##*:}"
ROOT="${CFG_WORKSPACE}"

if [[ ! -x "${CFG_AGENT}" ]]; then
  if [[ "${FUSEBOX_CLI_DRY_RUN}" == "1" ]]; then
    echo "warning: fusebox-agent not executable (dry-run continues): ${CFG_AGENT}" >&2
  else
    echo "error: fusebox-agent not executable: ${CFG_AGENT}" >&2
    exit 2
  fi
fi

already() {
  if command -v ss >/dev/null 2>&1; then
    ss -ltn | grep -qE "[.:]${PORT}[[:space:]]"
  else
    return 1
  fi
}

if already; then
  echo "fusebox-agent already listening on ${LISTEN}; leaving it alone."
  if [[ "${FUSEBOX_CLI_DRY_RUN}" == "1" ]]; then
    echo "# dry-run: would not start a second agent. If nothing were listening, argv would be:"
    fusebox_print_argv env FUSEBOX_TOKEN="<redacted>" "$CFG_AGENT" serve --root "$ROOT" --listen "$LISTEN"
  fi
  exit 0
fi

CMD=("$CFG_AGENT" serve --root "$ROOT" --listen "$LISTEN")

if [[ "${FUSEBOX_CLI_DRY_RUN}" == "1" ]]; then
  echo "# config: ${FUSEBOX_MODES_CONFIG_RESOLVED}"
  echo "# FUSEBOX_TOKEN: would be injected from ${CFG_TOKEN_FILE} (value not shown)"
  echo "# argv:"
  fusebox_print_argv env FUSEBOX_TOKEN="<redacted>" "${CMD[@]}"
  exit 0
fi

fusebox_load_token
export FUSEBOX_TOKEN
LOG="${CFG_LOG_DIR}/fusebox-agent.modes.log"
mkdir -p "${CFG_LOG_DIR}" "${CFG_WORKSPACE}"
# Background start; do not replace an existing leftover process.
nohup env FUSEBOX_TOKEN="$FUSEBOX_TOKEN" "${CMD[@]}" >>"$LOG" 2>&1 &
echo "started fusebox-agent pid $! listen ${LISTEN} log ${LOG}"

#!/usr/bin/env bash
# Isolated + forwards only: --oci-network none, no --ai-proxy, each config --forward.
# Container has no general internet; only tunneled local ports.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${DIR}/lib.sh"

fusebox_parse_cli "$@"
fusebox_resolve_common "mode-forwards"
fusebox_common_sandbox_args
SANDBOX_ARGS+=(--oci-network none)
if [[ ${#CFG_FORWARDS[@]} -eq 0 ]]; then
  echo "warning: forwards list is empty; this mode will start isolated with no tunnels." >&2
  echo "warning: uncomment ports in the config (e.g. 5173, 3000, 8080) if you need --forward." >&2
fi
fusebox_append_forwards
fusebox_exec_sandbox

#!/usr/bin/env bash
# Isolated + AI proxy + forwards: none network, allowlist proxy, plus --forward tunnels.
# Typical: model calls via proxy, a local dev port (Vite/Next) tunneled in.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${DIR}/lib.sh"

fusebox_parse_cli "$@"
fusebox_resolve_common "mode-ai-proxy-forwards"
fusebox_common_sandbox_args
SANDBOX_ARGS+=(--oci-network none)
fusebox_append_ai_proxy
if [[ ${#CFG_FORWARDS[@]} -eq 0 ]]; then
  echo "warning: forwards list is empty; same as mode-ai-proxy until you enable ports in the config." >&2
fi
fusebox_append_forwards
fusebox_exec_sandbox

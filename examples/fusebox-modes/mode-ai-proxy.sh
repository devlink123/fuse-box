#!/usr/bin/env bash
# Isolated + AI proxy: --oci-network none --ai-proxy + allowlist hosts.
# Default-safe mode used on this box for Claude / GLM (no general internet).
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${DIR}/lib.sh"

fusebox_parse_cli "$@"
fusebox_resolve_common "mode-ai-proxy"
fusebox_common_sandbox_args
SANDBOX_ARGS+=(--oci-network none)
fusebox_append_ai_proxy
fusebox_exec_sandbox

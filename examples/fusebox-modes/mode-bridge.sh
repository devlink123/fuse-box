#!/usr/bin/env bash
# Bridge / full egress: --oci-network bridge (kiri0). Applies config --forward if present.
# Does not enable --ai-proxy. Does not persist nft/iptables.
# If the 12:08 CST kiri0 FORWARD allows are missing, warn and refuse unless
# FUSEBOX_APPLY_KIRI0_FORWARD=1 (live rules only) or FUSEBOX_BRIDGE_CONTINUE_WITHOUT_FORWARD=1.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "${DIR}/lib.sh"

fusebox_parse_cli "$@"
fusebox_resolve_common "mode-bridge"
fusebox_check_kiri0_forward
fusebox_common_sandbox_args
SANDBOX_ARGS+=(--oci-network bridge)
fusebox_append_forwards
fusebox_exec_sandbox

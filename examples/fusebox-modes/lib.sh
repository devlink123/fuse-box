# Shared helpers for fusebox-modes scripts. Source only; not executed alone.
# Token is loaded into FUSEBOX_TOKEN (never argv, never printed).

MODE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PARSE_CONFIG_PY="${MODE_DIR}/parse_config.py"

fusebox_modes_usage() {
  local name="${1:-$(basename "$0")}"
  cat <<USAGE
Usage: ${name} [--dry-run] [--config FILE] [--session NAME] [--phase task|setup] [--] [sandbox-command...]

  --dry-run     Print the exact argv (and the sg kiri wrapper) without launching.
                Also honored as FUSEBOX_DRY_RUN=1.
  --config FILE Config YAML. Default: FUSEBOX_MODES_CONFIG or ${MODE_DIR}/fusebox-modes.yaml
  --session     State dir name under paths.state_dir (default: FUSEBOX_SESSION or mode-default).
  --phase       Overrides config phase (task|setup). Also FUSEBOX_PHASE.
  After --, remaining args are the command inside the sandbox.
  If no command is given, defaults to: /bin/bash

Environment:
  FUSEBOX_MODES_CONFIG   Config path
  FUSEBOX_DRY_RUN=1      Same as --dry-run
  FUSEBOX_SESSION        Session / state-dir name
  FUSEBOX_PHASE          task|setup
  FUSEBOX_TOKEN          If already set, used as-is (not printed). Else loaded from token_file.
  FUSEBOX_BIN_DIR        If set, fills sandbox/agent/proxy_bash as $FUSEBOX_BIN_DIR/<name>
  FUSEBOX_SANDBOX / FUSEBOX_AGENT / FUSEBOX_PROXY_BASH / FUSEBOX_SOCKET
  FUSEBOX_WORKSPACE / FUSEBOX_STATE_DIR / FUSEBOX_LOG_DIR / FUSEBOX_TOKEN_FILE
  FUSEBOX_CLAUDE_DIR / FUSEBOX_SERVER / FUSEBOX_AGENT_LISTEN / FUSEBOX_IMAGE
                         Override individual config paths after YAML load.
  FUSEBOX_APPLY_KIRI0_FORWARD=1
                         bridge mode only: add live iptables-legacy FORWARD allows (never persist).
  FUSEBOX_BRIDGE_CONTINUE_WITHOUT_FORWARD=1
                         bridge mode only: continue with a warning if kiri0 FORWARD rules are missing.
USAGE
}

# Repo root when this pack lives under examples/fusebox-modes/
fusebox_repo_root() {
  if [[ -n "${FUSEBOX_REPO_ROOT:-}" ]]; then
    printf '%s\n' "$FUSEBOX_REPO_ROOT"
    return 0
  fi
  # MODE_DIR/../.. == repository root for the checked-in layout
  (cd "${MODE_DIR}/../.." && pwd)
}

fusebox_abs_path() {
  local raw="$1" base="$2"
  if [[ -z "$raw" ]]; then
    printf '%s\n' ""
    return 0
  fi
  if [[ "$raw" == /* ]]; then
    printf '%s\n' "$raw"
    return 0
  fi
  # Expand leading ./ against base
  (cd "$base" && realpath -m -- "$raw")
}

fusebox_apply_path_overrides() {
  local root
  root="$(fusebox_repo_root)"

  # Resolve relative YAML paths against the repository root first.
  CFG_BINS="$(fusebox_abs_path "${CFG_BINS}" "$root")"
  CFG_SANDBOX="$(fusebox_abs_path "${CFG_SANDBOX}" "$root")"
  CFG_AGENT="$(fusebox_abs_path "${CFG_AGENT}" "$root")"
  CFG_PROXY_BASH="$(fusebox_abs_path "${CFG_PROXY_BASH}" "$root")"
  CFG_WORKSPACE="$(fusebox_abs_path "${CFG_WORKSPACE}" "$root")"
  CFG_STATE_DIR="$(fusebox_abs_path "${CFG_STATE_DIR}" "$root")"
  CFG_LOG_DIR="$(fusebox_abs_path "${CFG_LOG_DIR}" "$root")"
  CFG_TOKEN_FILE="$(fusebox_abs_path "${CFG_TOKEN_FILE}" "$root")"
  if [[ -n "${CFG_CLAUDE_DIR}" ]]; then
    CFG_CLAUDE_DIR="$(fusebox_abs_path "${CFG_CLAUDE_DIR}" "$root")"
  fi
  # socket / server / listen / image stay as given unless env overrides (socket is usually absolute)

  if [[ -n "${FUSEBOX_BIN_DIR:-}" ]]; then
    local b
    b="$(fusebox_abs_path "$FUSEBOX_BIN_DIR" "$root")"
    CFG_BINS="$b"
    CFG_SANDBOX="${b}/fusebox-sandbox"
    CFG_AGENT="${b}/fusebox-agent"
    CFG_PROXY_BASH="${b}/proxy-bash"
  fi
  if [[ -n "${FUSEBOX_SANDBOX:-}" ]]; then CFG_SANDBOX="$(fusebox_abs_path "$FUSEBOX_SANDBOX" "$root")"; fi
  if [[ -n "${FUSEBOX_AGENT:-}" ]]; then CFG_AGENT="$(fusebox_abs_path "$FUSEBOX_AGENT" "$root")"; fi
  if [[ -n "${FUSEBOX_PROXY_BASH:-}" ]]; then CFG_PROXY_BASH="$(fusebox_abs_path "$FUSEBOX_PROXY_BASH" "$root")"; fi
  if [[ -n "${FUSEBOX_SOCKET:-}" ]]; then CFG_SOCKET="$FUSEBOX_SOCKET"; fi
  if [[ -n "${FUSEBOX_IMAGE:-}" ]]; then CFG_IMAGE="$FUSEBOX_IMAGE"; fi
  if [[ -n "${FUSEBOX_WORKSPACE:-}" ]]; then CFG_WORKSPACE="$(fusebox_abs_path "$FUSEBOX_WORKSPACE" "$root")"; fi
  if [[ -n "${FUSEBOX_STATE_DIR:-}" ]]; then CFG_STATE_DIR="$(fusebox_abs_path "$FUSEBOX_STATE_DIR" "$root")"; fi
  if [[ -n "${FUSEBOX_LOG_DIR:-}" ]]; then CFG_LOG_DIR="$(fusebox_abs_path "$FUSEBOX_LOG_DIR" "$root")"; fi
  if [[ -n "${FUSEBOX_TOKEN_FILE:-}" ]]; then CFG_TOKEN_FILE="$(fusebox_abs_path "$FUSEBOX_TOKEN_FILE" "$root")"; fi
  if [[ -n "${FUSEBOX_CLAUDE_DIR:-}" ]]; then
    CFG_CLAUDE_DIR="$(fusebox_abs_path "$FUSEBOX_CLAUDE_DIR" "$root")"
  fi
  if [[ -n "${FUSEBOX_SERVER:-}" ]]; then CFG_SERVER="$FUSEBOX_SERVER"; fi
  if [[ -n "${FUSEBOX_AGENT_LISTEN:-}" ]]; then CFG_AGENT_LISTEN="$FUSEBOX_AGENT_LISTEN"; fi
  return 0
}

fusebox_load_config() {
  local cfg="${FUSEBOX_MODES_CONFIG:-${MODE_DIR}/fusebox-modes.yaml}"
  if [[ ! -f "$cfg" ]]; then
    echo "error: config not found: $cfg" >&2
    return 2
  fi
  FUSEBOX_MODES_CONFIG_RESOLVED="$cfg"
  # shellcheck disable=SC1090
  eval "$(python3 "$PARSE_CONFIG_PY" "$cfg")"
  fusebox_apply_path_overrides
}

fusebox_parse_cli() {
  FUSEBOX_CLI_DRY_RUN="${FUSEBOX_DRY_RUN:-}"
  FUSEBOX_CLI_SESSION="${FUSEBOX_SESSION:-}"
  FUSEBOX_CLI_PHASE="${FUSEBOX_PHASE:-}"
  FUSEBOX_CMD=()
  local seen_dd=0
  while [[ $# -gt 0 ]]; do
    if [[ $seen_dd -eq 1 ]]; then
      FUSEBOX_CMD+=("$1")
      shift
      continue
    fi
    case "$1" in
      --)
        seen_dd=1
        shift
        ;;
      --dry-run)
        FUSEBOX_CLI_DRY_RUN=1
        shift
        ;;
      --config)
        FUSEBOX_MODES_CONFIG="$2"
        shift 2
        ;;
      --config=*)
        FUSEBOX_MODES_CONFIG="${1#--config=}"
        shift
        ;;
      --session)
        FUSEBOX_CLI_SESSION="$2"
        shift 2
        ;;
      --session=*)
        FUSEBOX_CLI_SESSION="${1#--session=}"
        shift
        ;;
      --phase)
        FUSEBOX_CLI_PHASE="$2"
        shift 2
        ;;
      --phase=*)
        FUSEBOX_CLI_PHASE="${1#--phase=}"
        shift
        ;;
      -h|--help)
        fusebox_modes_usage
        exit 0
        ;;
      --*)
        echo "error: unknown option $1 (put sandbox flags after --, or see --help)" >&2
        return 2
        ;;
      *)
        FUSEBOX_CMD+=("$1")
        shift
        ;;
    esac
  done
}

fusebox_resolve_common() {
  fusebox_load_config
  if [[ -n "${FUSEBOX_CLI_PHASE}" ]]; then
    CFG_PHASE="$FUSEBOX_CLI_PHASE"
  fi
  local default_session="${1:-example}"
  FUSEBOX_SESSION_NAME="${FUSEBOX_CLI_SESSION:-$default_session}"
  FUSEBOX_STATE_PATH="${CFG_STATE_DIR}/${FUSEBOX_SESSION_NAME}"
  if [[ -z "${FUSEBOX_CMD[*]:-}" ]]; then
    FUSEBOX_CMD=(/bin/bash)
  fi
  if [[ ! -x "${CFG_SANDBOX}" ]]; then
    if [[ "${FUSEBOX_CLI_DRY_RUN}" == "1" ]]; then
      echo "warning: fusebox-sandbox not executable (dry-run continues): ${CFG_SANDBOX}" >&2
    else
      echo "error: fusebox-sandbox not executable: ${CFG_SANDBOX}" >&2
      return 2
    fi
  fi
  if [[ ! -x "${CFG_PROXY_BASH}" ]]; then
    if [[ "${FUSEBOX_CLI_DRY_RUN}" == "1" ]]; then
      echo "warning: proxy-bash not executable (dry-run continues): ${CFG_PROXY_BASH}" >&2
    else
      echo "error: proxy-bash not executable: ${CFG_PROXY_BASH}" >&2
      return 2
    fi
  fi
}

# Load token into env only. Never echo the value.
fusebox_load_token() {
  if [[ -n "${FUSEBOX_TOKEN:-}" ]]; then
    return 0
  fi
  local f="${CFG_TOKEN_FILE}"
  if [[ ! -f "$f" ]]; then
    echo "error: token file missing: $f (set FUSEBOX_TOKEN or create the file, mode 0600)" >&2
    return 2
  fi
  local mode
  mode="$(stat -c '%a' "$f" 2>/dev/null || echo '?')"
  if [[ "$mode" != "600" && "$mode" != "400" ]]; then
    echo "warning: token file mode is ${mode}, expected 0600 or 0400: $f" >&2
  fi
  # Trim a single trailing newline only; do not print.
  FUSEBOX_TOKEN="$(python3 -c 'import pathlib,sys; t=pathlib.Path(sys.argv[1]).read_bytes(); sys.stdout.buffer.write(t[:-1] if t.endswith(b"\n") else t)' "$f")"
  export FUSEBOX_TOKEN
}

fusebox_common_sandbox_args() {
  # Caller appends mode-specific flags, then -- and command.
  SANDBOX_ARGS=(
    "$CFG_SANDBOX"
    --driver kiri
    --oci-image "$CFG_IMAGE"
    --oci-socket "$CFG_SOCKET"
    --server "$CFG_SERVER"
    --proxy-bash "$CFG_PROXY_BASH"
    --workspace "$CFG_WORKSPACE"
    --state-dir "$FUSEBOX_STATE_PATH"
    --phase "$CFG_PHASE"
  )
  if [[ "${CFG_KEEP_STATE_DIR}" == "1" ]]; then
    SANDBOX_ARGS+=(--keep-state-dir)
  fi
  if [[ -n "${CFG_CLAUDE_DIR}" && -d "${CFG_CLAUDE_DIR}" ]]; then
    SANDBOX_ARGS+=(--claude-dir "$CFG_CLAUDE_DIR")
  elif [[ -n "${CFG_CLAUDE_DIR}" ]]; then
    echo "warning: claude_dir not a directory, skipping --claude-dir: ${CFG_CLAUDE_DIR}" >&2
  fi
}

fusebox_append_allow_hosts() {
  local h
  if [[ ${#CFG_ALLOW_HOSTS[@]} -eq 0 ]]; then
    echo "warning: provider allowlist is empty; --ai-proxy will have no --ai-proxy-allow-host" >&2
    return 0
  fi
  for h in "${CFG_ALLOW_HOSTS[@]}"; do
    SANDBOX_ARGS+=(--ai-proxy-allow-host "$h")
  done
}

fusebox_append_forwards() {
  local f
  if [[ ${#CFG_FORWARDS[@]} -eq 0 ]]; then
    return 0
  fi
  for f in "${CFG_FORWARDS[@]}"; do
    SANDBOX_ARGS+=(--forward "$f")
  done
}

fusebox_append_ai_proxy() {
  SANDBOX_ARGS+=(--ai-proxy)
  if [[ -n "${CFG_AI_PROXY_UPSTREAM}" ]]; then
    SANDBOX_ARGS+=(--ai-proxy-upstream "$CFG_AI_PROXY_UPSTREAM")
  fi
  fusebox_append_allow_hosts
  if [[ "${CFG_INJECT_AGENT_GUIDE}" == "1" ]]; then
    SANDBOX_ARGS+=(--inject-agent-guide)
  fi
}

# Print argv with shell quoting. Never include the token value.
fusebox_print_argv() {
  local q=() a
  for a in "$@"; do
    q+=("$(printf '%q' "$a")")
  done
  printf '%s\n' "${q[*]}"
}

fusebox_exec_sandbox() {
  # Final command: sg kiri -- env FUSEBOX_TOKEN=... fusebox-sandbox ... -- cmd
  local wrapper=(sg kiri -- env)
  # Pass token via env in the real exec path only; dry-run mentions the file, not the value.
  if [[ "${FUSEBOX_CLI_DRY_RUN}" == "1" ]]; then
    echo "# config: ${FUSEBOX_MODES_CONFIG_RESOLVED}"
    echo "# session state: ${FUSEBOX_STATE_PATH}"
    echo "# FUSEBOX_TOKEN: would be injected from ${CFG_TOKEN_FILE} into the sandbox env (value not shown)"
    echo "# wrapper:"
    echo "sg kiri -- env FUSEBOX_TOKEN=<redacted> \\"
    echo "# argv:"
    fusebox_print_argv "${SANDBOX_ARGS[@]}" -- "${FUSEBOX_CMD[@]}"
    return 0
  fi
  fusebox_load_token
  export FUSEBOX_TOKEN
  exec sg kiri -- env FUSEBOX_TOKEN="$FUSEBOX_TOKEN" "${SANDBOX_ARGS[@]}" -- "${FUSEBOX_CMD[@]}"
}

# kiri0 FORWARD check (iptables-legacy). Comments must match the 12:08 CST live rules.
# On this box the binary lives in /usr/sbin, which is often not on PATH, and listing
# FORWARD needs sudo (lock /run/xtables.lock). Never persist rules.
FUSEBOX_KIRI0_OUT_COMMENT="kiri0 outbound"
FUSEBOX_KIRI0_RET_COMMENT="kiri0 established return"
FUSEBOX_IPTABLES_LEGACY=""

fusebox_find_iptables_legacy() {
  if [[ -n "${FUSEBOX_IPTABLES_LEGACY}" && -x "${FUSEBOX_IPTABLES_LEGACY}" ]]; then
    return 0
  fi
  local c
  for c in iptables-legacy /usr/sbin/iptables-legacy /sbin/iptables-legacy; do
    if [[ "$c" == /* && -x "$c" ]]; then
      FUSEBOX_IPTABLES_LEGACY="$c"
      return 0
    fi
    if command -v "$c" >/dev/null 2>&1; then
      FUSEBOX_IPTABLES_LEGACY="$(command -v "$c")"
      return 0
    fi
  done
  return 1
}

# Prints FORWARD -S listing to stdout. Returns 0 on success, 127 if binary missing, 1 if list failed.
fusebox_iptables_legacy_S_FORWARD() {
  if ! fusebox_find_iptables_legacy; then
    return 127
  fi
  local bin="$FUSEBOX_IPTABLES_LEGACY" out
  if out="$("$bin" -S FORWARD 2>/dev/null)"; then
    printf '%s\n' "$out"
    return 0
  fi
  if command -v sudo >/dev/null 2>&1 && out="$(sudo -n "$bin" -S FORWARD 2>/dev/null)"; then
    printf '%s\n' "$out"
    return 0
  fi
  return 1
}

fusebox_kiri0_forward_present() {
  local rules rc
  rules="$(fusebox_iptables_legacy_S_FORWARD)" && rc=0 || rc=$?
  if [[ $rc -ne 0 ]]; then
    return 1
  fi
  if grep -q -- "${FUSEBOX_KIRI0_OUT_COMMENT}" <<<"$rules" \
    && grep -q -- "${FUSEBOX_KIRI0_RET_COMMENT}" <<<"$rules"; then
    return 0
  fi
  return 1
}

fusebox_apply_kiri0_forward_live() {
  # Live only. Never writes /etc/iptables or calls iptables-save / netfilter-persistent.
  if ! fusebox_find_iptables_legacy; then
    echo "error: iptables-legacy not found (tried PATH, /usr/sbin, /sbin)" >&2
    return 2
  fi
  echo "warning: applying live iptables-legacy FORWARD allows for kiri0 (not persisted)." >&2
  sudo "${FUSEBOX_IPTABLES_LEGACY}" -A FORWARD -i kiri0 -m comment --comment "${FUSEBOX_KIRI0_OUT_COMMENT}" -j ACCEPT
  sudo "${FUSEBOX_IPTABLES_LEGACY}" -A FORWARD -o kiri0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment "${FUSEBOX_KIRI0_RET_COMMENT}" -j ACCEPT
}

fusebox_check_kiri0_forward() {
  local rules rc
  rules="$(fusebox_iptables_legacy_S_FORWARD)" && rc=0 || rc=$?
  if [[ $rc -eq 0 ]] && grep -q -- "${FUSEBOX_KIRI0_OUT_COMMENT}" <<<"$rules" \
    && grep -q -- "${FUSEBOX_KIRI0_RET_COMMENT}" <<<"$rules"; then
    echo "# kiri0 FORWARD allows are present (live iptables-legacy; not persisted)."
    return 0
  fi
  if [[ $rc -eq 127 ]]; then
    echo "warning: iptables-legacy not found; cannot verify kiri0 FORWARD allows." >&2
  elif [[ $rc -ne 0 ]]; then
    echo "warning: could not list iptables-legacy FORWARD (need /usr/sbin on PATH or sudo -n)." >&2
  fi
  echo "warning: live kiri0 FORWARD allows from the 12:08 CST test are missing." >&2
  echo "warning: with FORWARD policy DROP, --oci-network bridge will not reach the public internet." >&2
  echo "warning: this script will not silently add iptables rules." >&2
  if [[ "${FUSEBOX_APPLY_KIRI0_FORWARD:-}" == "1" ]]; then
    if [[ "${FUSEBOX_CLI_DRY_RUN}" == "1" ]]; then
      echo "# dry-run: would run live (not persisted) iptables-legacy -A FORWARD for kiri0 outbound + established return"
      return 0
    fi
    fusebox_apply_kiri0_forward_live
    return 0
  fi
  if [[ "${FUSEBOX_BRIDGE_CONTINUE_WITHOUT_FORWARD:-}" == "1" ]]; then
    echo "warning: continuing without kiri0 FORWARD allows because FUSEBOX_BRIDGE_CONTINUE_WITHOUT_FORWARD=1" >&2
    return 0
  fi
  echo "error: refusing to start bridge mode." >&2
  echo "  To continue anyway: FUSEBOX_BRIDGE_CONTINUE_WITHOUT_FORWARD=1 $0 --dry-run" >&2
  echo "  To add live rules only (never persistent): FUSEBOX_APPLY_KIRI0_FORWARD=1 $0 ..." >&2
  return 3
}

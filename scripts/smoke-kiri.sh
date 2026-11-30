#!/usr/bin/env bash
# Run in Linux/WSL with a running Windows agent serving HOST_WORKSPACE.
set -euo pipefail
: "${HOST_WORKSPACE:?set to the disposable host workspace as seen by WSL}"
: "${FUSEBOX_TOKEN:?set the tunnel token for the running agent}"
: "${FUSEBOX_SERVER:?set the agent WebSocket URL}"
bin=${FUSEBOX_BIN_DIR:-./dist}
fixture=$(mktemp -d "${HOST_WORKSPACE%/}/fusebox-smoke.XXXXXXXX")
state=$(mktemp -d)
session=${fixture##*/}
cleanup() {
  rm -f -- "$state/provider/settings.json"
  rm -f -- "$fixture/input.txt" "$fixture/result.txt"
  rmdir -- "$fixture" || printf 'Additional smoke task files remain in %s\n' "$fixture" >&2
  # A disconnected FUSE mount can fail stat(). Never cross it during cleanup.
  rm -rf --one-file-system -- "$state"
}
trap cleanup EXIT
printf '%s\n' "Windows fixture ${fixture##*/}" > "$fixture/input.txt"
args=(--driver kiri --server "$FUSEBOX_SERVER" --session "$session" --state-dir "$state"
      --mount-host-agents=false --oci-network none
      --proxy-bash "$bin/proxy-bash" --oci-image "${FUSEBOX_IMAGE:-debian:bookworm-slim}")
if [[ -n ${FUSEBOX_OCI_USERNS:-} ]]; then args+=(--oci-userns "$FUSEBOX_OCI_USERNS"); fi
if [[ -n ${FUSEBOX_CLAUDE_BIN:-} ]]; then
  : "${FUSEBOX_CLAUDE_SETTINGS:?set the path to the Claude Code provider settings.json}"
  mkdir -m 700 "$state/provider"
  # Let the sandbox launcher inject credentials into the upstream request.
  python3 - "$FUSEBOX_CLAUDE_SETTINGS" "$state/provider/settings.json" <<'PY'
import json
import os
import sys

with open(sys.argv[1], encoding="utf-8-sig") as src:
    env = json.load(src)["env"]
keys = ("ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_MODEL")
provider = {key: env[key] for key in keys if env.get(key)}
if not (provider.get("ANTHROPIC_API_KEY") or provider.get("ANTHROPIC_AUTH_TOKEN")):
    sys.exit("The smoke task needs an API key or auth token in settings.env")
provider["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
provider["API_TIMEOUT_MS"] = "30000"
provider["CLAUDE_CODE_MAX_RETRIES"] = "0"
with os.fdopen(os.open(sys.argv[2], os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as dest:
    json.dump({"env": provider}, dest)
PY
  claude_bin=$(realpath -- "$FUSEBOX_CLAUDE_BIN")
  args+=(--bind "$claude_bin:/opt/claude:ro" --claude-dir "$state/provider" --ai-proxy)
  if [[ ${FUSEBOX_AI_PROXY_ALLOW_PRIVATE:-0} == 1 ]]; then
    args+=(--ai-proxy-allow-private)
  fi
  task="Read /workspace/$session/input.txt. Write /workspace/$session/result.txt containing the input line followed by the exact suffix ' (written by Kiri)' and a single newline."
  "$bin/fusebox-sandbox" "${args[@]}" -- /opt/claude -p --max-turns 4 --tools Read,Write \
    --allowedTools Read,Write --strict-mcp-config --no-session-persistence "$task" </dev/null
else
  "$bin/fusebox-sandbox" "${args[@]}" -- /bin/sh -ec '
    cd "/workspace/$1"
    IFS= read -r line < input.txt
    printf "%s\n" "$line (written by Kiri)" > result.txt
  ' sh "${fixture##*/}"
fi
expected=$(<"$fixture/input.txt")
printf '%s\n' "$expected (written by Kiri)" | cmp - "$fixture/result.txt"
echo 'PASS: Kiri read the Windows fixture and the host observed the expected bytes.'

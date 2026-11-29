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
  # Remove the staged provider credentials even if the guest left extra files.
  rm -f -- "$state/$session/home/.claude/settings.json"
  rm -f -- "$fixture/input.txt" "$fixture/result.txt"
  rmdir -- "$fixture" || printf 'Additional smoke task files remain in %s\n' "$fixture" >&2
  # A disconnected FUSE mount can fail stat(). Never cross it during cleanup.
  rm -rf --one-file-system -- "$state"
}
trap cleanup EXIT
printf '%s\n' "Windows fixture ${fixture##*/}" > "$fixture/input.txt"
args=(--driver kiri --server "$FUSEBOX_SERVER" --session "$session" --state-dir "$state"
      --proxy-bash "$bin/proxy-bash" --oci-image "${FUSEBOX_IMAGE:-debian:bookworm-slim}")
if [[ -n ${FUSEBOX_OCI_USERNS:-} ]]; then args+=(--oci-userns "$FUSEBOX_OCI_USERNS"); fi
if [[ -n ${FUSEBOX_CLAUDE_BIN:-} ]]; then
  : "${FUSEBOX_CLAUDE_SETTINGS:?set the path to the Claude Code provider settings.json}"
  home="$state/$session/home"
  mkdir -p -m 700 "$home/.claude"
  install -m 755 "$FUSEBOX_CLAUDE_BIN" "$home/claude"
  # Copy only the provider settings needed by the CLI into this private session.
  python3 - "$FUSEBOX_CLAUDE_SETTINGS" "$home/.claude/settings.json" <<'PY'
import json
import os
import sys

with open(sys.argv[1], encoding="utf-8-sig") as src:
    env = json.load(src)["env"]
keys = ("ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_MODEL")
provider = {key: env[key] for key in keys if env.get(key)}
if not provider.get("ANTHROPIC_BASE_URL") or not (provider.get("ANTHROPIC_API_KEY") or provider.get("ANTHROPIC_AUTH_TOKEN")):
    sys.exit("The smoke task needs an API endpoint and API key or auth token in settings.env")
provider["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
with os.fdopen(os.open(sys.argv[2], os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as dest:
    json.dump({"env": provider}, dest)
PY
  args+=(--oci-network "${FUSEBOX_OCI_NETWORK:-none}")
  task="Read /workspace/$session/input.txt. Write /workspace/$session/result.txt containing the input line followed by the exact suffix ' (written by Kiri)' and a single newline."
  "$bin/fusebox-sandbox" "${args[@]}" -- /home/sandbox/claude -p --tools Read,Write \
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

# fusebox-modes — network mode example scripts

Runnable examples for common `fusebox-sandbox` network setups under `--driver kiri`.
Shared config: `fusebox-modes.yaml` (provider allowlist + optional `--forward` list).

These scripts are examples, not a second CLI. Build binaries first (`./dist/...` as in `docs/user-guide.md`), or point env at your install.

## Config

- Default: `examples/fusebox-modes/fusebox-modes.yaml` next to the scripts
- Override: `FUSEBOX_MODES_CONFIG=/path/to.yaml` or `--config FILE`
- Relative paths in the YAML are resolved against the **repository root**
- Path env overrides: `FUSEBOX_BIN_DIR`, `FUSEBOX_SANDBOX`, `FUSEBOX_AGENT`, `FUSEBOX_PROXY_BASH`, `FUSEBOX_SOCKET`, `FUSEBOX_WORKSPACE`, `FUSEBOX_STATE_DIR`, `FUSEBOX_LOG_DIR`, `FUSEBOX_TOKEN_FILE`, `FUSEBOX_CLAUDE_DIR`, `FUSEBOX_SERVER`, `FUSEBOX_AGENT_LISTEN`, `FUSEBOX_IMAGE`
- `providers[].hosts` → `--ai-proxy-allow-host` (hostnames only; no secrets)
- `ai_proxy_upstream`: default empty → omit `--ai-proxy-upstream`; `--ai-proxy` inherits from `--claude-dir/settings.json` when you set `claude_dir` / `FUSEBOX_CLAUDE_DIR`
- `forwards`: default `[]` (commented 5173 / 3000 / 8080). Enable only when you want tunnels.

```bash
python3 parse_config.py --json fusebox-modes.yaml
```

Do not commit token files, logs, or session dirs.

## Scripts

| Script | What it does |
| --- | --- |
| `mode-ai-proxy.sh` | `--oci-network none --ai-proxy` + every config allow-host. Default-safe for Claude/GLM with no general internet. |
| `mode-forwards.sh` | `--oci-network none`, no `--ai-proxy`, only config `--forward` tunnels. |
| `mode-ai-proxy-forwards.sh` | Proxy allowlist + forwards (model via proxy, local dev port tunneled). |
| `mode-bridge.sh` | `--oci-network bridge` (full egress via the OCI bridge, e.g. kiri0). Applies forwards if set. No `--ai-proxy`. |
| `start-agent.sh` | Starts `fusebox-agent serve` only if the listen port is free. Does not kill an existing agent. |

Scripts assume the agent is often already running. Args after `--` are the sandbox command (default `/bin/bash`). Token is injected as `FUSEBOX_TOKEN` from `token_file` (never argv, never printed). Kiri socket access uses `sg kiri`.

Dry-run (print argv only):

```bash
cd examples/fusebox-modes
./mode-ai-proxy.sh --dry-run
FUSEBOX_DRY_RUN=1 ./mode-forwards.sh
./mode-ai-proxy-forwards.sh --dry-run -- /bin/bash -lc 'echo hi'
./mode-bridge.sh --dry-run --phase setup -- /bin/bash -lc 'getent hosts deb.debian.org'
./start-agent.sh --dry-run
```

## Example runs

```bash
# From repo root after building ./dist
export FUSEBOX_TOKEN="$(openssl rand -hex 32)"   # or use token_file
./examples/fusebox-modes/start-agent.sh

# 1) Isolated + AI proxy
./examples/fusebox-modes/mode-ai-proxy.sh --session glm-proxy -- claude --version

# 2) Forwards only (enable forwards in a local yaml copy first)
./examples/fusebox-modes/mode-forwards.sh --config /path/to.yaml --session dev-fwd -- /bin/bash

# 3) Proxy + forwards
./examples/fusebox-modes/mode-ai-proxy-forwards.sh --config /path/to.yaml --session glm-dev -- claude --version

# 4) Bridge egress (keep probes in-container: --phase setup + /bin/bash)
./examples/fusebox-modes/mode-bridge.sh --phase setup --session kiri0-probe -- /bin/bash -lc 'getent hosts deb.debian.org'
```

`--allow-all-local-ports` and `--allow-source` are **not** container-egress flags.

## Host caveat: bridge / kiri0 FORWARD

`--oci-network bridge` needs the host FORWARD path to allow the OCI bridge (on Kiri, often `kiri0`). Some hosts install Docker alongside Kiri and end up with `iptables-legacy` `FORWARD` policy `DROP` plus Docker-only accepts, so kiri0 egress fails until live FORWARD allows exist.

`mode-bridge.sh` checks for live comments `kiri0 outbound` / `kiri0 established return`:

- Present → continue
- Missing → warn and **refuse** (unless opted in)
- Live-only add (never persistent / never writes `/etc/iptables`): `FUSEBOX_APPLY_KIRI0_FORWARD=1 ./mode-bridge.sh ...`
- Continue without rules: `FUSEBOX_BRIDGE_CONTINUE_WITHOUT_FORWARD=1 ./mode-bridge.sh ...`

This repository does **not** persist host firewall rules. Prefer `iptables-legacy` on hosts where the nft `iptables` frontend is not the filter in use for FORWARD.

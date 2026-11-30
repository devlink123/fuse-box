package bashproxy

import (
	"bytes"
	"strings"
	"testing"

	"github.com/devlink123/fuse-box/internal/protocol"
)

func TestClassifyVenueExecMatrix(t *testing.T) {
	cfg := DefaultVenueConfig("/workspace")

	cases := []struct {
		name         string
		phase        string
		in           VenueInput
		wantVenue    VenueKind
		wantDirect   bool
		wantShell    string
		wantRejectRe string
	}{
		{
			name:  "setup_phase_keeps_everything_in_container",
			phase: "setup",
			in: VenueInput{
				Tool: "npm",
				Argv: []string{"install", "-g", "@anthropic-ai/claude-code"},
				Cwd:  "/workspace",
			},
			wantVenue: VenueContainer,
		},
		{
			name: "task_phase_workspace_git_pushes_down_direct_argv",
			in: VenueInput{
				Tool: "git",
				Argv: []string{"status", "--short"},
				Cwd:  "/workspace",
			},
			wantVenue:  VenueHost,
			wantDirect: true,
			wantShell:  "none",
		},
		{
			name: "task_phase_home_is_not_an_agent_signal",
			in: VenueInput{
				Tool: "python3",
				Argv: []string{"-m", "pytest"},
				Cwd:  "/workspace",
				Env:  []string{"HOME=/home/sandbox", "CLAUDE_CONFIG_DIR=/home/sandbox/.claude"},
			},
			wantVenue:  VenueHost,
			wantDirect: true,
			wantShell:  "none",
		},
		{
			name: "task_phase_target_env_pointing_to_agent_stays_in_container",
			in: VenueInput{
				Tool: "python3",
				Argv: []string{"-m", "pip", "install", "foo"},
				Cwd:  "/workspace",
				Env:  []string{"HOME=/home/sandbox", "VIRTUAL_ENV=/home/sandbox/.venv"},
			},
			wantVenue: VenueContainer,
		},
		{
			name: "task_phase_inline_target_env_pointing_to_agent_stays_in_container",
			in: VenueInput{
				CommandStr: "npm_config_prefix=/home/sandbox/.claude/plugins npm install pkg",
				Cwd:        "/workspace",
			},
			wantVenue: VenueContainer,
		},
		{
			name: "task_phase_ai_agent_prefix_arg_stays_in_container",
			in: VenueInput{
				Tool: "npm",
				Argv: []string{"install", "--prefix", "/home/sandbox/.claude/plugins"},
				Cwd:  "/workspace",
			},
			wantVenue: VenueContainer,
		},
		{
			name: "task_phase_container_only_tool_apt_stays_in_container",
			in: VenueInput{
				CommandStr:   "apt-get update && apt-get install -y jq",
				Cwd:          "/workspace",
				HasShellMeta: true,
			},
			wantVenue: VenueContainer,
		},
		{
			name: "task_phase_explicit_usr_bin_python3_stays_in_container",
			in: VenueInput{
				CommandStr: "/usr/bin/python3 /etc/os-release",
				Cwd:        "/workspace",
			},
			wantVenue: VenueContainer,
		},
		{
			name: "task_phase_claude_cli_stays_in_container",
			in: VenueInput{
				CommandStr: "claude -p 'hello'",
				Cwd:        "/workspace",
			},
			wantVenue: VenueContainer,
		},
		{
			name: "task_phase_host_local_tool_vivado_pushes_down",
			in: VenueInput{
				Tool: "vivado",
				Argv: []string{"-mode", "batch", "-source", "/workspace/synth.tcl"},
				Cwd:  "/home/sandbox",
			},
			wantVenue:  VenueHost,
			wantDirect: true,
			wantShell:  "none",
		},
		{
			name: "task_phase_windows_path_and_com_port_push_down",
			in: VenueInput{
				CommandStr: `esptool.py --port COM3 write_flash 0x0 C:\fw\app.bin`,
				Cwd:        "/home/sandbox",
			},
			wantVenue:  VenueHost,
			wantDirect: true,
			wantShell:  "none",
		},
		{
			name: "task_phase_linux_usb_device_pushes_down",
			in: VenueInput{
				CommandStr: "picocom -b 115200 /dev/ttyUSB0",
				Cwd:        "/home/sandbox",
			},
			wantVenue:  VenueHost,
			wantDirect: true,
			wantShell:  "none",
		},
		{
			name: "task_phase_host_tool_with_container_tmp_rejects",
			in: VenueInput{
				Tool: "vivado",
				Argv: []string{"-log", "/tmp/vivado.log"},
				Cwd:  "/workspace",
			},
			wantVenue:    VenueReject,
			wantRejectRe: ".fusebox-tmp",
		},
		{
			name: "task_phase_mixed_workspace_and_tmp_cp_stays_in_container",
			in: VenueInput{
				CommandStr: "cp /workspace/a.txt /tmp/b.txt",
				Cwd:        "/workspace",
			},
			wantVenue: VenueContainer,
		},
		{
			name: "task_phase_mixed_workspace_and_tmp_cd_and_cp_stays_in_container",
			in: VenueInput{
				CommandStr:   "cd /workspace && cp /workspace/a.txt /tmp/b.txt",
				Cwd:          "/workspace",
				HasShellMeta: true,
			},
			wantVenue: VenueContainer,
		},
		{
			name: "task_phase_mixed_workspace_and_tmp_git_apply_rejects",
			in: VenueInput{
				Tool: "git",
				Argv: []string{"apply", "/tmp/patch.diff"},
				Cwd:  "/workspace",
			},
			wantVenue:    VenueReject,
			wantRejectRe: ".fusebox-tmp",
		},
		{
			name: "task_phase_pure_tmp_stays_in_container",
			in: VenueInput{
				CommandStr: "python3 /tmp/helper.py",
				Cwd:        "/tmp",
			},
			wantVenue: VenueContainer,
		},
		{
			name: "task_phase_bash_c_with_pipe_uses_bash_shell",
			in: VenueInput{
				CommandStr:   "git status | head -n 5",
				Cwd:          "/workspace",
				HasShellMeta: true,
			},
			wantVenue:  VenueHost,
			wantDirect: false,
			wantShell:  "bash",
		},
		{
			name: "task_phase_pwsh_prefers_pwsh",
			in: VenueInput{
				CommandStr: "pwsh -Command Get-Date",
				Cwd:        "/workspace",
			},
			wantVenue:  VenueHost,
			wantDirect: false,
			wantShell:  "pwsh",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := cfg
			if tc.phase != "" {
				c.Phase = tc.phase
			}
			got := ClassifyVenue(tc.in, c)
			if got.Venue != tc.wantVenue {
				t.Fatalf("Venue=%q, want %q (reason=%q reject=%q)", got.Venue, tc.wantVenue, got.Reason, got.RejectMessage)
			}
			if got.UseDirectArgv != tc.wantDirect {
				t.Fatalf("UseDirectArgv=%v, want %v", got.UseDirectArgv, tc.wantDirect)
			}
			if tc.wantShell != "" && got.PreferredShell != tc.wantShell {
				t.Fatalf("PreferredShell=%q, want %q", got.PreferredShell, tc.wantShell)
			}
			if tc.wantRejectRe != "" && !strings.Contains(got.RejectMessage, tc.wantRejectRe) {
				t.Fatalf("RejectMessage=%q missing %q", got.RejectMessage, tc.wantRejectRe)
			}
		})
	}
}

func TestMergeVenueConfigDynamicOverrides(t *testing.T) {
	remote := &protocol.ExecVenueConfig{
		DefaultPhase:    "task",
		HostLocalTools:  []string{"quartus_sh"},
		AIAgentPrefixes: []string{"/opt/custom-agent"},
	}
	env := []string{
		"FUSEBOX_PHASE=setup",
		"FUSEBOX_HOST_LOCAL_PREFIXES=C:\\Xilinx\\Vivado,/opt/Xilinx",
	}
	merged := MergeVenueConfig("/workspace", remote, env)
	if merged.Phase != "setup" {
		t.Fatalf("Phase=%q, want setup", merged.Phase)
	}
	if !containsStringFold(merged.HostLocalTools, "quartus_sh") {
		t.Fatalf("missing remote HostLocalTools quartus_sh")
	}
	if !matchesAnyPrefix("/opt/custom-agent/bin/cli", merged.AIAgentPrefixes) {
		t.Fatalf("missing remote AIAgentPrefixes")
	}
	if !matchesAnyPrefix(`C:\Xilinx\Vivado\2024.1\bin\vivado.bat`, merged.HostLocalPrefixes) {
		t.Fatalf("missing Windows HostLocalPrefixes after comma split")
	}
}

func TestFilterAndClassifyGuestEnvFourCategories(t *testing.T) {
	cfg := DefaultVenueConfig("/workspace")
	env := []string{
		// Category 1: kept if workspace/neutral
		"VIRTUAL_ENV=/workspace/.venv",
		"PYTHONPATH=/workspace/src:/workspace/lib",
		"CI=true",
		// Category 2: dropped (identity/home/tmp)
		"HOME=/home/sandbox",
		"USER=sandbox",
		"USERPROFILE=C:\\Users\\real",
		"TMPDIR=/tmp",
		// Category 3: dropped (runtime/linker/agent secrets)
		"PATH=/opt/fusebox/shims:/usr/bin",
		"LD_PRELOAD=/tmp/evil.so",
		"NODE_OPTIONS=--require=/tmp/hook.js",
		"PYTHONHOME=/usr",
		"CLAUDE_CONFIG_DIR=/home/sandbox/.claude",
		"ANTHROPIC_AUTH_TOKEN=sk-ant-secret",
		"FUSEBOX_TOKEN=tok-secret",
		// Category 4: dropped because value targets /home/sandbox or AI agent prefix
		"PIP_CACHE_DIR=/home/sandbox/.cache/pip",
		"CARGO_HOME=/home/sandbox/.cargo",
		"CUSTOM_TOOL_DIR=/home/sandbox/.claude/plugins",
	}
	got := FilterAndClassifyGuestEnv(env, cfg)
	if got["VIRTUAL_ENV"] != "/workspace/.venv" || got["PYTHONPATH"] != "/workspace/src:/workspace/lib" || got["CI"] != "true" {
		t.Fatalf("expected Category 1 vars to be preserved, got %+v", got)
	}
	for _, dropped := range []string{
		"HOME", "USER", "USERPROFILE", "TMPDIR",
		"PATH", "LD_PRELOAD", "NODE_OPTIONS", "PYTHONHOME",
		"CLAUDE_CONFIG_DIR", "ANTHROPIC_AUTH_TOKEN", "FUSEBOX_TOKEN",
		"PIP_CACHE_DIR", "CARGO_HOME", "CUSTOM_TOOL_DIR",
	} {
		if _, exists := got[dropped]; exists {
			t.Fatalf("expected %s to be dropped, got %+v", dropped, got)
		}
	}
}

func TestRunEntrypointFailClosedWithoutControlSock(t *testing.T) {
	r := &Runner{WorkspaceMount: "/workspace"}
	var out, errBuf bytes.Buffer
	rc := r.RunEntrypoint("bash", []string{"-c", "echo should-not-run"}, "/workspace", nil, strings.NewReader(""), &out, &errBuf)
	if rc != 126 {
		t.Fatalf("expected exit 126 when ControlSock is empty, got %d (out=%q err=%q)", rc, out.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "FUSEBOX_CONTROL_SOCK") {
		t.Fatalf("expected clear stderr error, got %q", errBuf.String())
	}
}

package main

import (
	"strings"
	"testing"

	"github.com/devlink123/fuse-box/internal/sandbox"
)

func TestParseSandboxCLIArgsFirecrackerFields(t *testing.T) {
	opts, err := parseSandboxCLIArgs([]string{
		"-driver", "firecracker",
		"-fc-virtiofsd", "/opt/virtiofsd",
		"-fc-workspace-mount", "/data/ws",
		"-fc-virtiofs-tag", "fusebox_workspace",
		"-fc-control-vsock-port", "5001",
		"-fc-tunnel-vsock-port", "5002",
		"-fc-tunnel-target", "ws://127.0.0.1:8765/v1/tunnel",
		"-fc-tunnel-token", "tok-secret-not-logged",
		"-fc-kernel", "/k/vmlinux",
		"-fc-rootfs", "/k/rootfs.ext4",
		"-forward", "8080:5173",
		"echo", "hi",
	})
	if err != nil {
		t.Fatalf("parseSandboxCLIArgs: %v", err)
	}
	if opts.Driver != "firecracker" || opts.VirtiofsdBin != "/opt/virtiofsd" {
		t.Fatalf("unexpected driver/virtiofsd: %+v", opts)
	}
	if opts.WorkspaceHostMount != "/data/ws" || opts.VirtioFSTag != "fusebox_workspace" {
		t.Fatalf("unexpected virtiofs mount/tag: %+v", opts)
	}
	if opts.VsockControlPort != 5001 || opts.VsockTunnelPort != 5002 {
		t.Fatalf("unexpected vsock ports: %+v", opts)
	}
	if opts.HostTunnelTarget == "" || opts.HostTunnelToken != "tok-secret-not-logged" {
		t.Fatalf("unexpected tunnel target/token: %+v", opts)
	}
	cfg, err := opts.OrchestratorConfig()
	if err != nil {
		t.Fatalf("OrchestratorConfig: %v", err)
	}
	if cfg.VirtiofsdBin != opts.VirtiofsdBin || cfg.HostTunnelToken != opts.HostTunnelToken {
		t.Fatalf("orchestrator missing firecracker fields: %+v", cfg)
	}
	if len(cfg.ForwardPorts) != 1 || cfg.ForwardPorts[0].RemotePort != 5173 {
		t.Fatalf("forward rules: %+v", cfg.ForwardPorts)
	}
	if len(opts.Command) != 2 || opts.Command[0] != "echo" {
		t.Fatalf("command: %v", opts.Command)
	}
}

func TestParseSandboxCLIArgsVsockDefaults(t *testing.T) {
	opts, err := parseSandboxCLIArgs(nil)
	if err != nil {
		t.Fatal(err)
	}
	if opts.VsockControlPort != sandbox.DefaultVsockControlPort {
		t.Fatalf("control port default: %d", opts.VsockControlPort)
	}
	if opts.VsockTunnelPort != sandbox.DefaultVsockTunnelPort {
		t.Fatalf("tunnel port default: %d", opts.VsockTunnelPort)
	}
	if opts.VirtioFSTag != sandbox.DefaultVirtioFSTag {
		t.Fatalf("virtiofs tag default: %q", opts.VirtioFSTag)
	}
	if len(opts.Command) != 1 || opts.Command[0] != "bash" {
		t.Fatalf("default command: %v", opts.Command)
	}
}

func TestParseSandboxCLIArgsInvalidForward(t *testing.T) {
	opts, err := parseSandboxCLIArgs([]string{"-forward", "bad:port"})
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	_, err = opts.OrchestratorConfig()
	if err == nil || !strings.Contains(err.Error(), "invalid --forward") {
		t.Fatalf("expected forward parse error, got %v", err)
	}
}

func TestParseSandboxCLIArgsBindAndOCIUser(t *testing.T) {
	opts, err := parseSandboxCLIArgs([]string{
		"-driver", "kiri",
		"-oci-user", "1000:1000",
		"-bind", "/opt/host-claude:/home/sandbox/.local/bin/claude:ro",
		"-bind", "/tmp/tools:/opt/tools",
		"-bind", `C:\Tools\claude.exe:/usr/local/bin/claude:ro`,
		"id",
	})
	if err != nil {
		t.Fatalf("parseSandboxCLIArgs: %v", err)
	}
	if opts.OCIUser != "1000:1000" {
		t.Fatalf("OCIUser: %q", opts.OCIUser)
	}
	if len(opts.ExtraBinds) != 3 {
		t.Fatalf("ExtraBinds: %+v", opts.ExtraBinds)
	}
	if opts.ExtraBinds[0].Host != "/opt/host-claude" || opts.ExtraBinds[0].Guest != "/home/sandbox/.local/bin/claude" || !opts.ExtraBinds[0].ReadOnly {
		t.Fatalf("bind 0: %+v", opts.ExtraBinds[0])
	}
	if opts.ExtraBinds[1].Host != "/tmp/tools" || opts.ExtraBinds[1].Guest != "/opt/tools" || opts.ExtraBinds[1].ReadOnly {
		t.Fatalf("bind 1 should default to rw: %+v", opts.ExtraBinds[1])
	}
	if opts.ExtraBinds[2].Host != `C:\Tools\claude.exe` || opts.ExtraBinds[2].Guest != "/usr/local/bin/claude" || !opts.ExtraBinds[2].ReadOnly {
		t.Fatalf("windows drive bind: %+v", opts.ExtraBinds[2])
	}
	cfg, err := opts.OrchestratorConfig()
	if err != nil {
		t.Fatalf("OrchestratorConfig: %v", err)
	}
	if cfg.OCIUser != "1000:1000" {
		t.Fatalf("cfg.OCIUser: %q", cfg.OCIUser)
	}
	if len(cfg.ExtraBinds) != 3 || cfg.ExtraBinds[0].Guest != "/home/sandbox/.local/bin/claude" {
		t.Fatalf("cfg.ExtraBinds: %+v", cfg.ExtraBinds)
	}
}

func TestParseSandboxCLIArgsInvalidBind(t *testing.T) {
	for _, raw := range []string{"", "onlyhost", "host:relative", "/host:/guest:xx"} {
		_, err := parseSandboxCLIArgs([]string{"-bind", raw})
		if err == nil {
			t.Fatalf("expected parse error for bind %q", raw)
		}
	}
}

func TestParseBindRWExplicit(t *testing.T) {
	m, err := parseBind("/data:/mnt/data:rw")
	if err != nil {
		t.Fatal(err)
	}
	if m.ReadOnly || m.Host != "/data" || m.Guest != "/mnt/data" {
		t.Fatalf("rw bind: %+v", m)
	}
}

func TestParseSandboxCLIArgsHostAgentFlags(t *testing.T) {
	// Default: --mount-host-agents is true.
	defOpts, err := parseSandboxCLIArgs([]string{"bash"})
	if err != nil {
		t.Fatalf("default parse: %v", err)
	}
	if defOpts.Driver != "auto" {
		t.Fatalf("expected --driver to default to auto, got %q", defOpts.Driver)
	}
	if !defOpts.MountHostAgents {
		t.Fatalf("expected --mount-host-agents to default to true")
	}
	defCfg, err := defOpts.OrchestratorConfig()
	if err != nil {
		t.Fatal(err)
	}
	if defCfg.DisableAutoMountHostAgents {
		t.Fatalf("expected DisableAutoMountHostAgents=false by default")
	}

	// Explicit opt-out + explicit --agent-bind.
	opts, err := parseSandboxCLIArgs([]string{
		"-mount-host-agents=false",
		"-agent-bind", "claude=/opt/host/claude",
		"-agent-bind", "codex=/opt/host/codex",
		"claude", "--version",
	})
	if err != nil {
		t.Fatalf("parseSandboxCLIArgs: %v", err)
	}
	if opts.MountHostAgents {
		t.Fatalf("expected MountHostAgents=false")
	}
	if len(opts.HostAgentBinds) != 2 || opts.HostAgentBinds[0].Name != "claude" || opts.HostAgentBinds[0].HostPath != "/opt/host/claude" {
		t.Fatalf("unexpected HostAgentBinds: %+v", opts.HostAgentBinds)
	}
	cfg, err := opts.OrchestratorConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DisableAutoMountHostAgents || len(cfg.HostAgentBinds) != 2 {
		t.Fatalf("unexpected OrchestratorConfig: disable=%v binds=%+v", cfg.DisableAutoMountHostAgents, cfg.HostAgentBinds)
	}

	if _, err := parseSandboxCLIArgs([]string{"-agent-bind", "missing-equals"}); err == nil {
		t.Fatalf("expected invalid --agent-bind to fail")
	}
}

func TestParseSandboxCLIArgsReverseListen(t *testing.T) {
	opts, err := parseSandboxCLIArgs([]string{"-listen", "0.0.0.0:8765", "-token", "t1", "claude"})
	if err != nil {
		t.Fatalf("parse -listen: %v", err)
	}
	if opts.Listen != "0.0.0.0:8765" || !opts.ListenTLS {
		t.Fatalf("unexpected listen opts: %+v", opts)
	}

	// Mutual exclusion and TLS flag checks.
	badCases := [][]string{
		{"-listen", "0.0.0.0:8765", "-server", "ws://127.0.0.1:8765/v1/tunnel"},
		{"-listen", "0.0.0.0:8765", "-tls-cert", "/tmp/c.pem"},
		{"-listen", "0.0.0.0:8765", "-tls-key", "/tmp/k.pem"},
		{"-listen", "0.0.0.0:8765", "-listen-tls=false", "-tls-cert", "/tmp/c.pem", "-tls-key", "/tmp/k.pem"},
		{"-tls-cert", "/tmp/c.pem", "-tls-key", "/tmp/k.pem"},
	}
	for _, args := range badCases {
		if _, err := parseSandboxCLIArgs(args); err == nil {
			t.Errorf("expected parse error for args %v", args)
		}
	}

	bannerTLS := reverseBanner("0.0.0.0:8765", "[::]:8765", true, "sha256:abcd", "gen-tok", true)
	if !strings.Contains(bannerTLS, "wss://<this-host>:8765/v1/reverse") ||
		!strings.Contains(bannerTLS, "--server-fingerprint sha256:abcd") ||
		!strings.Contains(bannerTLS, "--token gen-tok") {
		t.Fatalf("unexpected TLS banner:\n%s", bannerTLS)
	}

	bannerPlain := reverseBanner("192.168.1.5:8765", "192.168.1.5:8765", false, "", "user-tok", false)
	if !strings.Contains(bannerPlain, "ws://192.168.1.5:8765/v1/reverse") ||
		strings.Contains(bannerPlain, "user-tok") ||
		!strings.Contains(bannerPlain, "WARNING") {
		t.Fatalf("unexpected plaintext banner:\n%s", bannerPlain)
	}
}

func TestParseSandboxCLIArgsAIProxy(t *testing.T) {
	t.Setenv("TEST_AI_KEY", "secret-val-99")
	opts, err := parseSandboxCLIArgs([]string{
		"-driver", "kiri",
		"-oci-network", "none",
		"-ai-proxy-upstream", "https://open.bigmodel.cn/api/anthropic",
		"-ai-proxy-port", "19090",
		"-ai-proxy-allow-host", "cdn.bigmodel.cn",
		"-ai-proxy-header", "Authorization=env:TEST_AI_KEY",
		"-ai-proxy-allow-private",
		"-inject-agent-guide",
		"claude",
	})
	if err != nil {
		t.Fatalf("parseSandboxCLIArgs: %v", err)
	}
	cfg, err := opts.OrchestratorConfig()
	if err != nil {
		t.Fatalf("OrchestratorConfig: %v", err)
	}
	if !cfg.AIProxy.Enabled || cfg.AIProxy.UpstreamURL != "https://open.bigmodel.cn/api/anthropic" || cfg.AIProxy.GuestPort != 19090 {
		t.Fatalf("unexpected AIProxy cfg: %+v", cfg.AIProxy)
	}
	if cfg.AIProxy.InjectHeaders["Authorization"] != "secret-val-99" || !cfg.AIProxy.AllowPrivateUpstream || !cfg.InjectAgentGuide {
		t.Fatalf("unexpected AIProxy headers/flags: %+v inject=%v", cfg.AIProxy, cfg.InjectAgentGuide)
	}
}

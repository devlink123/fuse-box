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

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/devlink123/fuse-box/internal/sandbox"
)

type forwardList []string

func (f *forwardList) String() string { return strings.Join(*f, ",") }
func (f *forwardList) Set(v string) error {
	*f = append(*f, v)
	return nil
}

func main() {
	// Re-exec hook for Linux namespace-init child process.
	sandbox.RunSandboxInitIfRequested()

	driver := flag.String("driver", "namespace", "Sandbox backend: namespace, oci, kiri, docker, podman, or firecracker")
	serverURL := flag.String("server", "ws://127.0.0.1:8765/v1/tunnel", "Host Agent WebSocket tunnel URL")
	token := flag.String("token", os.Getenv("FUSEBOX_TOKEN"), "Tunnel Bearer authentication token")
	sessionID := flag.String("session", "", "Optional explicit session ID")
	stateRoot := flag.String("state-dir", "", "Host directory for session mounts and state")
	proxyBash := flag.String("proxy-bash", "", "Path to proxy-bash binary (auto-detected beside fusebox-sandbox if empty)")
	claudeDir := flag.String("claude-dir", "", "Optional ~/.claude directory to sync via portable whitelist")
	seccomp := flag.Bool("seccomp", true, "Enable BPF/OCI seccomp syscall filter (blocks AF_VSOCK, io_uring, mount, ptrace)")
	memMB := flag.Int("memory-mb", 2048, "Sandbox memory limit in MiB (OCI / Firecracker)")
	cpus := flag.Float64("cpus", 2.0, "Sandbox CPU limit (OCI / Firecracker)")
	ociImage := flag.String("oci-image", "debian:bookworm-slim", "Container image when using oci/kiri/docker/podman driver")
	ociSocket := flag.String("oci-socket", "", "Optional explicit KIRI_SOCKET or Docker Unix socket")
	ociNetwork := flag.String("oci-network", "none", "OCI container network mode (default isolated 'none')")
	ociUserns := flag.String("oci-userns", "", "OCI container userns mode (default 'keep-id' on podman, 'private' on docker/kiri)")
	fcBin := flag.String("fc-bin", "", "Firecracker VMM binary path")
	fcJailer := flag.String("fc-jailer", "", "Firecracker jailer binary path")
	fcAllowUnjailed := flag.Bool("fc-allow-unjailed", false, "Allow running Firecracker without jailer if jailer is absent")
	fcKernel := flag.String("fc-kernel", "", "Firecracker vmlinux image path")
	fcRootfs := flag.String("fc-rootfs", "", "Firecracker ext4 rootfs image path")
	simRTT := flag.Duration("simulated-rtt", 0, "Simulated relay RTT latency")
	var forwards forwardList
	flag.Var(&forwards, "forward", "Forward TCP port [localPort:]remotePort (repeatable)")
	flag.Parse()

	cmdArgs := flag.Args()
	if len(cmdArgs) == 0 {
		cmdArgs = []string{"bash"}
	}

	pbashPath := *proxyBash
	if pbashPath == "" {
		if self, err := os.Executable(); err == nil {
			candidate := filepath.Join(filepath.Dir(self), "proxy-bash")
			if _, sErr := os.Stat(candidate); sErr == nil {
				pbashPath = candidate
			}
		}
		if pbashPath == "" {
			if lp, err := exec.LookPath("proxy-bash"); err == nil {
				pbashPath = lp
			}
		}
	}

	var fwdRules []sandbox.PortForwardRule
	for _, raw := range forwards {
		lp, rp, err := parseFwd(raw)
		if err != nil {
			log.Fatalf("invalid --forward %q: %v", raw, err)
		}
		fwdRules = append(fwdRules, sandbox.PortForwardRule{
			LocalListen: fmt.Sprintf("127.0.0.1:%d", lp),
			RemoteHost:  "127.0.0.1",
			RemotePort:  rp,
		})
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	sess, err := sandbox.StartManagedSession(ctx, sandbox.OrchestratorConfig{
		DriverName:      *driver,
		StateRootDir:    *stateRoot,
		SessionID:       *sessionID,
		ServerURL:       *serverURL,
		AuthToken:       *token,
		ProxyBashBin:    pbashPath,
		ClaudeGlobalSrc: *claudeDir,
		GuestWorkspace:  "/workspace",
		EnableSeccomp:   *seccomp,
		Limits: sandbox.ResourceLimits{
			MemoryMB: *memMB,
			CPUs:     *cpus,
			MaxPIDs:  256,
		},
		ForwardPorts:             fwdRules,
		OCIImage:                 *ociImage,
		OCISocket:                *ociSocket,
		OCINetwork:               *ociNetwork,
		OCIUserns:                *ociUserns,
		FirecrackerBin:           *fcBin,
		JailerBin:                *fcJailer,
		AllowUnjailedFirecracker: *fcAllowUnjailed,
		KernelImagePath:          *fcKernel,
		RootfsImagePath:          *fcRootfs,
		SimulatedRTT:             *simRTT,
	})
	if err != nil {
		log.Fatalf("start sandbox session failed: %v", err)
	}

	rc, execErr := sess.Instance.Exec(ctx, sandbox.ExecRequest{
		Command: cmdArgs,
		Cwd:     "/workspace",
		Stdin:   os.Stdin,
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
	})
	_ = sess.Close()

	if execErr != nil {
		log.Fatalf("sandbox exec error: %v", execErr)
	}
	os.Exit(rc)
}

func parseFwd(s string) (int, int, error) {
	parts := strings.Split(s, ":")
	if len(parts) == 1 {
		p, err := strconv.Atoi(parts[0])
		return p, p, err
	}
	if len(parts) == 2 {
		lp, err := strconv.Atoi(parts[0])
		if err != nil {
			return 0, 0, err
		}
		rp, err := strconv.Atoi(parts[1])
		return lp, rp, err
	}
	return 0, 0, fmt.Errorf("expected PORT or LOCAL_PORT:REMOTE_PORT")
}

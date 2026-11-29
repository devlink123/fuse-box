package sandbox

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/devlink123/fuse-box/internal/bashproxy"
	"github.com/devlink123/fuse-box/internal/fusefs"
	"github.com/google/uuid"
)

type PortForwardRule struct {
	LocalListen string // e.g. "127.0.0.1:5173"
	RemoteHost  string // default "127.0.0.1"
	RemotePort  int    // e.g. 5173
}

type OrchestratorConfig struct {
	DriverName               string // "namespace", "oci", "firecracker"
	StateRootDir             string
	SessionID                string
	ServerURL                string
	AuthToken                string
	ProxyBashBin             string
	ClaudeGlobalSrc          string
	GuestWorkspace           string
	EnableSeccomp            bool
	Limits                   ResourceLimits
	ForwardPorts             []PortForwardRule
	ExtraEnv                 map[string]string
	OCIRuntime               string
	OCIImage                 string
	OCISocket                string
	OCINetwork               string
	OCIUserns                string
	OCIUser                  string
	ExtraBinds               []BindMount
	FirecrackerBin           string
	JailerBin                string
	AllowUnjailedFirecracker bool
	KernelImagePath          string
	RootfsImagePath          string
	ScratchImagePath         string
	VirtiofsdBin             string
	WorkspaceHostMount       string
	VirtioFSSockPath         string
	VirtioFSTag              string
	VirtioFSCache            string
	VirtioFSSandbox          string
	VsockControlPort         uint32
	VsockTunnelPort          uint32
	HostTunnelTarget         string
	HostTunnelToken          string
	SimulatedRTT             time.Duration
}

// ManagedSession encapsulates the FUSE mount, Controller, PortForwarder, and Sandbox Instance for one Cloud Code session.
type ManagedSession struct {
	SessionID   string
	StateDir    string
	MountDir    string
	ShortRunDir string
	Ctrl        *fusefs.Controller
	Mount       *fusefs.MountHandle
	Instance    Instance
}

func SelectDriver(name, ociRuntime string) (Driver, error) {
	switch name {
	case "", "namespace":
		return NewNamespaceDriver(), nil
	case "oci", "kiri", "docker", "podman":
		rt := ociRuntime
		if rt == "" && name != "oci" {
			rt = name
		}
		return NewOCIDriver(rt), nil
	case "firecracker":
		return NewFirecrackerDriver(), nil
	default:
		return nil, fmt.Errorf("unknown sandbox driver %q (expected namespace, oci, kiri, docker, podman, or firecracker)", name)
	}
}

// StartManagedSession connects to the Host Agent, mounts FUSE outside the sandbox boundary, syncs portable ~/.claude,
// starts the selected sandbox driver, and binds TCP port forwards (inside the guest netns when supported).
func StartManagedSession(ctx context.Context, cfg OrchestratorConfig) (*ManagedSession, error) {
	if cfg.SessionID == "" {
		cfg.SessionID = "sess-" + uuid.NewString()[:8]
	}
	if cfg.GuestWorkspace == "" {
		cfg.GuestWorkspace = "/workspace"
	}
	if cfg.StateRootDir == "" {
		cfg.StateRootDir = filepath.Join(os.TempDir(), "fusebox-sessions")
	}

	stateDir := filepath.Join(cfg.StateRootDir, cfg.SessionID)
	mountDir := filepath.Join(stateDir, "mount")
	vprocDir := filepath.Join(stateDir, "vproc")
	shimDir := filepath.Join(stateDir, "shims")
	runDir := filepath.Join(stateDir, "run")
	homeDir := filepath.Join(stateDir, "home")
	ctrlSock := filepath.Join(runDir, "ctrl.sock")
	var shortRunDir string
	// Keep Unix domain socket path strictly below Linux UNIX_PATH_MAX (108 bytes).
	if len(ctrlSock) > 90 {
		shortRunDir = filepath.Join("/tmp", "fbx-"+uuid.NewString()[:8])
		runDir = shortRunDir
		ctrlSock = filepath.Join(runDir, "ctrl.sock")
	}

	for _, d := range []string{mountDir, vprocDir, shimDir, runDir, homeDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			return nil, err
		}
	}

	cleanupEarly := func() {
		if shortRunDir != "" {
			_ = os.RemoveAll(shortRunDir)
		}
	}

	if cfg.ProxyBashBin != "" {
		if err := bashproxy.PopulateShimDir(shimDir, cfg.ProxyBashBin); err != nil {
			cleanupEarly()
			return nil, fmt.Errorf("populate shim dir: %w", err)
		}
	}

	if cfg.ClaudeGlobalSrc != "" {
		dstClaude := filepath.Join(homeDir, ".claude")
		if _, err := SyncClaudeGlobalDir(cfg.ClaudeGlobalSrc, dstClaude, nil); err != nil {
			cleanupEarly()
			return nil, fmt.Errorf("sync ~/.claude whitelist: %w", err)
		}
	}

	ctrl := fusefs.NewController(fusefs.ControllerConfig{
		ServerURL:      cfg.ServerURL,
		AuthToken:      cfg.AuthToken,
		SessionID:      cfg.SessionID,
		WorkspaceMount: cfg.GuestWorkspace,
		ControlSock:    ctrlSock,
		VProcDir:       vprocDir,
		SimulatedRTT:   cfg.SimulatedRTT,
	})
	if err := ctrl.Connect(ctx); err != nil {
		cleanupEarly()
		return nil, fmt.Errorf("connect tunnel: %w", err)
	}

	// Kiri/Docker/Podman bind-mount this FUSE directory into a container
	// that typically runs as uid 0. Without allow_other, Kiri 0.2.2 fails
	// container create with "File exists (os error 17)". Requires
	// user_allow_other in /etc/fuse.conf.
	mountOpts := fusefs.MountOptions{}
	switch cfg.DriverName {
	case "oci", "kiri", "docker", "podman":
		mountOpts.AllowOther = true
	}
	mnt, err := fusefs.MountFUSE(mountDir, ctrl, mountOpts)
	if err != nil {
		_ = ctrl.Close()
		cleanupEarly()
		return nil, fmt.Errorf("mount FUSE %s: %w", mountDir, err)
	}

	drv, err := SelectDriver(cfg.DriverName, cfg.OCIRuntime)
	if err != nil {
		_ = mnt.Unmount()
		_ = ctrl.Close()
		cleanupEarly()
		return nil, err
	}

	var hostTunnelToken string
	if cfg.HostTunnelTarget != "" {
		hostTunnelToken = cfg.HostTunnelToken
		if hostTunnelToken == "" {
			hostTunnelToken = cfg.AuthToken
		}
	}

	inst, err := drv.Start(ctx, SessionSpec{
		SessionID:                cfg.SessionID,
		SessionStateDir:          stateDir,
		FUSEMountDir:             mountDir,
		VProcDir:                 vprocDir,
		ShimDir:                  shimDir,
		ProxyBashBin:             cfg.ProxyBashBin,
		ControlSock:              ctrlSock,
		GuestWorkspace:           cfg.GuestWorkspace,
		HostMetrics:              ctrl.HostMetrics(),
		Limits:                   cfg.Limits,
		ExtraEnv:                 cfg.ExtraEnv,
		EnableSeccomp:            cfg.EnableSeccomp,
		OCIRuntime:               cfg.OCIRuntime,
		OCIImage:                 cfg.OCIImage,
		OCISocket:                cfg.OCISocket,
		OCINetwork:               cfg.OCINetwork,
		OCIUserns:                cfg.OCIUserns,
		OCIUser:                  cfg.OCIUser,
		ExtraBinds:               cfg.ExtraBinds,
		FirecrackerBin:           cfg.FirecrackerBin,
		JailerBin:                cfg.JailerBin,
		AllowUnjailedFirecracker: cfg.AllowUnjailedFirecracker,
		KernelImagePath:          cfg.KernelImagePath,
		RootfsImagePath:          cfg.RootfsImagePath,
		ScratchImagePath:         cfg.ScratchImagePath,
		VirtiofsdBin:             cfg.VirtiofsdBin,
		WorkspaceHostMount:       cfg.WorkspaceHostMount,
		VirtioFSSockPath:         cfg.VirtioFSSockPath,
		VirtioFSTag:              cfg.VirtioFSTag,
		VirtioFSCache:            cfg.VirtioFSCache,
		VirtioFSSandbox:          cfg.VirtioFSSandbox,
		VsockControlPort:         cfg.VsockControlPort,
		VsockTunnelPort:          cfg.VsockTunnelPort,
		HostTunnelTarget:         cfg.HostTunnelTarget,
		HostTunnelToken:          hostTunnelToken,
	})
	if err != nil {
		_ = mnt.Unmount()
		_ = ctrl.Close()
		cleanupEarly()
		return nil, err
	}

	netListenerProvider, hasSandboxNetns := inst.(SandboxNetListener)
	for _, fwd := range cfg.ForwardPorts {
		rHost := fwd.RemoteHost
		if rHost == "" {
			rHost = "127.0.0.1"
		}
		listen := fwd.LocalListen
		if listen == "" {
			listen = fmt.Sprintf("127.0.0.1:%d", fwd.RemotePort)
		}
		if hasSandboxNetns {
			ln, lErr := netListenerProvider.ListenTCP(listen)
			if lErr != nil {
				_ = inst.Stop(ctx)
				_ = mnt.Unmount()
				_ = ctrl.Close()
				cleanupEarly()
				return nil, fmt.Errorf("bind sandbox netns port forward %s -> %s:%d: %w", listen, rHost, fwd.RemotePort, lErr)
			}
			ctrl.PortForwarder().ServeListener(ln, rHost, fwd.RemotePort)
			continue
		}
		if _, bErr := ctrl.PortForwarder().Bind(listen, rHost, fwd.RemotePort); bErr != nil {
			_ = inst.Stop(ctx)
			_ = mnt.Unmount()
			_ = ctrl.Close()
			cleanupEarly()
			return nil, fmt.Errorf("bind port forward %s -> %s:%d: %w", listen, rHost, fwd.RemotePort, bErr)
		}
	}

	return &ManagedSession{
		SessionID:   cfg.SessionID,
		StateDir:    stateDir,
		MountDir:    mountDir,
		ShortRunDir: shortRunDir,
		Ctrl:        ctrl,
		Mount:       mnt,
		Instance:    inst,
	}, nil
}

func (m *ManagedSession) Close() error {
	stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if m.Instance != nil {
		_ = m.Instance.Stop(stopCtx)
	}
	if m.Mount != nil {
		_ = m.Mount.Unmount()
	}
	if m.Ctrl != nil {
		_ = m.Ctrl.Close()
	}
	if m.ShortRunDir != "" {
		_ = os.RemoveAll(m.ShortRunDir)
	}
	return nil
}

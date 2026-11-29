package sandbox

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/devlink123/fuse-box/internal/bashproxy"
	"github.com/devlink123/fuse-box/internal/fusefs"
	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/transport"
	"github.com/google/uuid"
)

type PortForwardRule struct {
	LocalListen string // e.g. "127.0.0.1:5173"
	RemoteHost  string // default "127.0.0.1"
	RemotePort  int    // e.g. 5173
}

type OrchestratorConfig struct {
	DriverName                 string // "namespace", "oci", "firecracker"
	StateRootDir               string
	SessionID                  string
	ServerURL                  string
	AuthToken                  string
	ProxyBashBin               string
	ClaudeGlobalSrc            string
	GuestWorkspace             string
	EnableSeccomp              bool
	Limits                     ResourceLimits
	ForwardPorts               []PortForwardRule
	ExtraEnv                   map[string]string
	OCIRuntime                 string
	OCIImage                   string
	OCISocket                  string
	OCINetwork                 string
	OCIUserns                  string
	OCIUser                    string
	ExtraBinds                 []BindMount
	FirecrackerBin             string
	JailerBin                  string
	AllowUnjailedFirecracker   bool
	KernelImagePath            string
	RootfsImagePath            string
	ScratchImagePath           string
	VirtiofsdBin               string
	WorkspaceHostMount         string
	VirtioFSSockPath           string
	VirtioFSTag                string
	VirtioFSCache              string
	VirtioFSSandbox            string
	VsockControlPort           uint32
	VsockTunnelPort            uint32
	HostTunnelTarget           string
	HostTunnelToken            string
	SimulatedRTT               time.Duration
	Phase                      string
	AIAgentPrefixes            []string
	HostLocalPrefixes          []string
	HostLocalTools             []string
	KeepStateDir               bool
	DisableAutoMountHostAgents bool
	HostAgentBinds             []HostAgentBind
	HostHomeDir                string
	InjectAgentGuide           bool
	AIProxy                    AIProxyConfig
	// ReverseAcceptor (fusebox-sandbox --listen) makes the session wait for fusebox-agent connect
	// instead of dialing ServerURL.
	ReverseAcceptor transport.ConnAcceptor
}

// ManagedSession encapsulates the FUSE mount, Controller, PortForwarder, and Sandbox Instance for one Cloud Code session.
type ManagedSession struct {
	SessionID    string
	StateDir     string
	MountDir     string
	ShortRunDir  string
	KeepStateDir bool
	SessionInfo  protocol.SessionInfo
	AgentGuide   string
	AIProxy      *AIAPIProxy
	Ctrl         *fusefs.Controller
	Mount        *fusefs.MountHandle
	Instance     Instance
}

func SelectDriver(name, ociRuntime string) (Driver, error) {
	drv, _, err := SelectDriverWithSocket(name, ociRuntime, "")
	return drv, err
}

// SelectDriverWithSocket resolves a sandbox driver name.
// Empty or "auto" probes runtimes in order: docker -> kiri -> podman -> namespace.
// Firecracker is explicit-only (--driver firecracker).
func SelectDriverWithSocket(name, ociRuntime, ociSocket string) (Driver, string, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "auto":
		if ociRuntime != "" && ociRuntime != "auto" {
			return NewOCIDriver(ociRuntime), ociRuntime, nil
		}
		if cliBin, envExtra, err := DetectOCIRuntime("auto", ociSocket); err == nil {
			resolved := inferOCIRuntimeName(cliBin, envExtra)
			return NewOCIDriver(resolved), resolved, nil
		}
		return NewNamespaceDriver(), "namespace", nil
	case "namespace":
		return NewNamespaceDriver(), "namespace", nil
	case "oci", "kiri", "docker", "podman":
		rt := strings.ToLower(strings.TrimSpace(ociRuntime))
		if rt == "" && strings.ToLower(strings.TrimSpace(name)) != "oci" {
			rt = strings.ToLower(strings.TrimSpace(name))
		}
		resolved := rt
		if resolved == "" || resolved == "auto" {
			if cliBin, envExtra, err := DetectOCIRuntime("auto", ociSocket); err == nil {
				resolved = inferOCIRuntimeName(cliBin, envExtra)
			} else {
				resolved = "oci"
			}
		}
		return NewOCIDriver(rt), resolved, nil
	case "firecracker":
		return NewFirecrackerDriver(), "firecracker", nil
	default:
		return nil, "", fmt.Errorf("unknown sandbox driver %q (expected auto, kiri, docker, podman, oci, namespace, or firecracker)", name)
	}
}

func inferOCIRuntimeName(cliBin string, envExtra []string) string {
	for _, kv := range envExtra {
		if strings.Contains(strings.ToLower(kv), "kiri") {
			return "kiri"
		}
	}
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(cliBin), ".exe"))
	switch base {
	case "kiri", "docker", "podman":
		return base
	default:
		return "oci"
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
		dirName := "fusebox-sessions"
		if uid := os.Getuid(); uid >= 0 {
			dirName = fmt.Sprintf("fusebox-sessions-%d", uid)
		}
		cfg.StateRootDir = filepath.Join(os.TempDir(), dirName)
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
		// Never leave synced session home/credentials on disk after a failed startup.
		_ = os.RemoveAll(homeDir)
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

	drv, resolvedDriver, err := SelectDriverWithSocket(cfg.DriverName, cfg.OCIRuntime, cfg.OCISocket)
	if err != nil {
		cleanupEarly()
		return nil, err
	}

	hostHome := cfg.HostHomeDir
	if hostHome == "" {
		hostHome, _ = os.UserHomeDir()
	}
	if err := ValidateUserExtraBinds(cfg.ExtraBinds, hostHome); err != nil {
		cleanupEarly()
		return nil, err
	}

	mergedBinds := append([]BindMount(nil), cfg.ExtraBinds...)
	var agentPathDirs []string
	hasMountedHostAgents := false
	if !cfg.DisableAutoMountHostAgents || len(cfg.HostAgentBinds) > 0 {
		agentBinds, binLinks, pathDirs, warns, err := ResolveHostAgentBinds(HostAgentResolveOptions{
			AutoDiscover: !cfg.DisableAutoMountHostAgents,
			HostHome:     hostHome,
			Explicit:     cfg.HostAgentBinds,
			Existing:     mergedBinds,
			OCIUser:      cfg.OCIUser,
			OCIUserns:    cfg.OCIUserns,
			DriverName:   resolvedDriver,
		})
		for _, w := range warns {
			log.Printf("fusebox-sandbox: %s", w)
		}
		if err != nil {
			cleanupEarly()
			return nil, fmt.Errorf("resolve host agent binds: %w", err)
		}
		if err := StageHostAgentLinks(homeDir, binLinks, mergedBinds); err != nil {
			cleanupEarly()
			return nil, fmt.Errorf("stage host agent links: %w", err)
		}
		mergedBinds = append(mergedBinds, agentBinds...)
		agentPathDirs = append(agentPathDirs, pathDirs...)
		hasMountedHostAgents = len(agentBinds) > 0
	}

	ctrl := fusefs.NewController(fusefs.ControllerConfig{
		ServerURL:      cfg.ServerURL,
		AuthToken:      cfg.AuthToken,
		SessionID:      cfg.SessionID,
		WorkspaceMount: cfg.GuestWorkspace,
		ControlSock:    ctrlSock,
		VProcDir:       vprocDir,
		SimulatedRTT:   cfg.SimulatedRTT,
		Acceptor:       cfg.ReverseAcceptor,
		Logf: func(format string, args ...any) {
			log.Printf("fusebox-sandbox: "+format, args...)
		},
	})
	if err := ctrl.Connect(ctx); err != nil {
		cleanupEarly()
		return nil, fmt.Errorf("connect tunnel: %w", err)
	}

	sessionInfo := BuildSessionInfo(cfg, resolvedDriver, ctrl.Capabilities())
	if _, err := WriteSessionInfo(runDir, sessionInfo); err != nil {
		_ = ctrl.Close()
		cleanupEarly()
		return nil, fmt.Errorf("stage session-info.json: %w", err)
	}
	agentGuideText := RenderAgentGuide(sessionInfo)
	guideHostPath, err := WriteAgentGuide(stateDir, sessionInfo)
	if err != nil {
		_ = ctrl.Close()
		cleanupEarly()
		return nil, fmt.Errorf("stage AGENT_GUIDE.md: %w", err)
	}
	mergedBinds = append(mergedBinds, BindMount{
		Host:     guideHostPath,
		Guest:    DefaultGuestAgentGuidePath,
		ReadOnly: true,
	})
	if cfg.InjectAgentGuide {
		if err := InjectAgentGuidePointer(homeDir, sessionInfo); err != nil {
			_ = ctrl.Close()
			cleanupEarly()
			return nil, fmt.Errorf("inject agent guide pointer: %w", err)
		}
	}

	// Kiri/Docker/Podman bind-mount this FUSE directory into a container
	// that typically runs as a different daemon/container UID. Without allow_other,
	// Kiri/Docker fail or get EACCES. Requires user_allow_other in /etc/fuse.conf.
	mountOpts := fusefs.MountOptions{}
	if drv.Name() == "oci" {
		mountOpts.AllowOther = true
	}
	mnt, err := fusefs.MountFUSE(mountDir, ctrl, mountOpts)
	if err != nil {
		_ = ctrl.Close()
		cleanupEarly()
		return nil, fmt.Errorf("mount FUSE %s: %w", mountDir, err)
	}

	resolvedOCIRuntime := cfg.OCIRuntime
	if resolvedOCIRuntime == "" && (resolvedDriver == "kiri" || resolvedDriver == "docker" || resolvedDriver == "podman") {
		resolvedOCIRuntime = resolvedDriver
	}

	var hostTunnelToken string
	if cfg.HostTunnelTarget != "" {
		hostTunnelToken = cfg.HostTunnelToken
		if hostTunnelToken == "" {
			hostTunnelToken = cfg.AuthToken
		}
	}

	extraEnv := make(map[string]string, len(cfg.ExtraEnv)+4)
	for k, v := range cfg.ExtraEnv {
		extraEnv[k] = v
	}
	if cfg.Phase != "" {
		if _, exists := extraEnv[bashproxy.EnvPhase]; !exists {
			extraEnv[bashproxy.EnvPhase] = cfg.Phase
		}
	}
	agentPrefixes := append([]string(nil), cfg.AIAgentPrefixes...)
	if hasMountedHostAgents {
		hasDefault := false
		for _, p := range agentPrefixes {
			if cleanGuestSlash(p) == DefaultGuestAgentRoot {
				hasDefault = true
				break
			}
		}
		if !hasDefault {
			agentPrefixes = append(agentPrefixes, DefaultGuestAgentRoot)
		}
	}
	if len(agentPrefixes) > 0 {
		if _, exists := extraEnv[bashproxy.EnvAgentPrefixes]; !exists {
			extraEnv[bashproxy.EnvAgentPrefixes] = strings.Join(agentPrefixes, ",")
		}
	}
	if len(cfg.HostLocalPrefixes) > 0 {
		if _, exists := extraEnv[bashproxy.EnvHostLocalPrefixes]; !exists {
			extraEnv[bashproxy.EnvHostLocalPrefixes] = strings.Join(cfg.HostLocalPrefixes, ",")
		}
	}
	if len(cfg.HostLocalTools) > 0 {
		if _, exists := extraEnv[bashproxy.EnvHostLocalTools]; !exists {
			extraEnv[bashproxy.EnvHostLocalTools] = strings.Join(cfg.HostLocalTools, ",")
		}
	}

	var (
		aiProxy       *AIAPIProxy
		aiGuestPort   int
		ociNetBridges []string
		ociForwarded  bool
	)
	cleanupAIProxy := func() {
		if aiProxy != nil {
			_ = aiProxy.Close()
		}
	}

	if cfg.AIProxy.Enabled || strings.TrimSpace(cfg.AIProxy.UpstreamURL) != "" {
		aiCfg := cfg.AIProxy
		aiCfg.Enabled = true
		if aiCfg.GuestPort <= 0 {
			aiCfg.GuestPort = DefaultAIProxyGuestPort
		}
		aiGuestPort = aiCfg.GuestPort
		if cfg.ClaudeGlobalSrc != "" {
			extURL, extHdrs, eErr := ExtractAIProxyFromClaudeSettings(cfg.ClaudeGlobalSrc)
			if eErr != nil {
				_ = mnt.Unmount()
				_ = ctrl.Close()
				cleanupEarly()
				return nil, fmt.Errorf("read claude settings for ai-proxy: %w", eErr)
			}
			if strings.TrimSpace(aiCfg.UpstreamURL) == "" && extURL != "" {
				aiCfg.UpstreamURL = extURL
			}
			if len(extHdrs) > 0 {
				mergedHdrs := make(map[string]string, len(extHdrs)+len(aiCfg.InjectHeaders))
				for k, v := range extHdrs {
					mergedHdrs[http.CanonicalHeaderKey(strings.TrimSpace(k))] = v
				}
				for k, v := range aiCfg.InjectHeaders {
					mergedHdrs[http.CanonicalHeaderKey(strings.TrimSpace(k))] = v
				}
				aiCfg.InjectHeaders = mergedHdrs
			}
		}
		if strings.TrimSpace(aiCfg.UpstreamURL) == "" {
			aiCfg.UpstreamURL = "https://api.anthropic.com"
		}
		var pErr error
		aiProxy, pErr = NewAIAPIProxy(aiCfg)
		if pErr != nil {
			_ = mnt.Unmount()
			_ = ctrl.Close()
			cleanupEarly()
			return nil, pErr
		}
		localProxyURL := fmt.Sprintf("http://127.0.0.1:%d", aiGuestPort)
		if cfg.ClaudeGlobalSrc != "" {
			if err := RewriteSyncedClaudeSettingsForProxy(homeDir, localProxyURL); err != nil {
				cleanupAIProxy()
				_ = mnt.Unmount()
				_ = ctrl.Close()
				cleanupEarly()
				return nil, fmt.Errorf("rewrite synced claude settings for ai-proxy: %w", err)
			}
		}
		if _, exists := extraEnv["ANTHROPIC_BASE_URL"]; !exists {
			extraEnv["ANTHROPIC_BASE_URL"] = localProxyURL
		}
		if drv.Name() == "oci" {
			if cfg.ProxyBashBin == "" {
				cleanupAIProxy()
				_ = mnt.Unmount()
				_ = ctrl.Close()
				cleanupEarly()
				return nil, fmt.Errorf("--ai-proxy with OCI driver requires --proxy-bash binary")
			}
			sockMode := ociSocketPerm(cfg.OCIUser, cfg.OCIUserns)
			if sockMode == 0o600 {
				_ = os.Chmod(runDir, 0o700)
			}
			sockPath := filepath.Join(runDir, "ai-proxy.sock")
			_ = os.Remove(sockPath)
			uLn, lErr := net.Listen("unix", sockPath)
			if lErr != nil {
				cleanupAIProxy()
				_ = mnt.Unmount()
				_ = ctrl.Close()
				cleanupEarly()
				return nil, fmt.Errorf("listen ai-proxy unix socket: %w", lErr)
			}
			if cErr := os.Chmod(sockPath, sockMode); cErr != nil {
				_ = uLn.Close()
				cleanupAIProxy()
				_ = mnt.Unmount()
				_ = ctrl.Close()
				cleanupEarly()
				return nil, fmt.Errorf("chmod ai-proxy unix socket: %w", cErr)
			}
			if err := aiProxy.ServeListener(uLn); err != nil {
				_ = uLn.Close()
				cleanupAIProxy()
				_ = mnt.Unmount()
				_ = ctrl.Close()
				cleanupEarly()
				return nil, err
			}
			ociNetBridges = append(ociNetBridges, fmt.Sprintf("127.0.0.1:%d=/opt/fusebox/run/ai-proxy.sock", aiGuestPort))
		}
	}

	// For OCI containers (especially under --oci-network none), expose --forward rules over
	// session-scoped Unix sockets in /opt/fusebox/run bridged onto container 127.0.0.1:<port>.
	if drv.Name() == "oci" && len(cfg.ForwardPorts) > 0 {
		if cfg.ProxyBashBin == "" {
			if strings.TrimSpace(cfg.OCINetwork) == "" || strings.EqualFold(strings.TrimSpace(cfg.OCINetwork), "none") {
				cleanupAIProxy()
				_ = mnt.Unmount()
				_ = ctrl.Close()
				cleanupEarly()
				return nil, fmt.Errorf("--forward with OCI --oci-network none requires --proxy-bash binary")
			}
		} else {
			ociForwarded = true
			sockMode := ociSocketPerm(cfg.OCIUser, cfg.OCIUserns)
			if sockMode == 0o600 {
				_ = os.Chmod(runDir, 0o700)
			}
			for idx, fwd := range cfg.ForwardPorts {
				rHost := fwd.RemoteHost
				if rHost == "" {
					rHost = "127.0.0.1"
				}
				listen := fwd.LocalListen
				if listen == "" {
					listen = fmt.Sprintf("127.0.0.1:%d", fwd.RemotePort)
				}
				sockName := fmt.Sprintf("fwd-%d.sock", idx)
				sockPath := filepath.Join(runDir, sockName)
				_ = os.Remove(sockPath)
				uLn, lErr := net.Listen("unix", sockPath)
				if lErr != nil {
					cleanupAIProxy()
					_ = mnt.Unmount()
					_ = ctrl.Close()
					cleanupEarly()
					return nil, fmt.Errorf("listen unix port forward %s: %w", listen, lErr)
				}
				if cErr := os.Chmod(sockPath, sockMode); cErr != nil {
					_ = uLn.Close()
					cleanupAIProxy()
					_ = mnt.Unmount()
					_ = ctrl.Close()
					cleanupEarly()
					return nil, fmt.Errorf("chmod unix port forward %s: %w", listen, cErr)
				}
				ctrl.PortForwarder().ServeListener(uLn, rHost, fwd.RemotePort)
				ociNetBridges = append(ociNetBridges, fmt.Sprintf("%s=/opt/fusebox/run/%s", listen, sockName))
			}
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
		ExtraEnv:                 extraEnv,
		EnableSeccomp:            cfg.EnableSeccomp,
		OCIRuntime:               resolvedOCIRuntime,
		OCIImage:                 cfg.OCIImage,
		OCISocket:                cfg.OCISocket,
		OCINetwork:               cfg.OCINetwork,
		OCIUserns:                cfg.OCIUserns,
		OCIUser:                  cfg.OCIUser,
		ExtraBinds:               mergedBinds,
		ExtraPathDirs:            agentPathDirs,
		OCINetBridges:            ociNetBridges,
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
		cleanupAIProxy()
		_ = mnt.Unmount()
		_ = ctrl.Close()
		cleanupEarly()
		return nil, err
	}

	netListenerProvider, hasSandboxNetns := inst.(SandboxNetListener)
	if aiProxy != nil && drv.Name() != "oci" {
		if !hasSandboxNetns {
			_ = inst.Stop(ctx)
			cleanupAIProxy()
			_ = mnt.Unmount()
			_ = ctrl.Close()
			cleanupEarly()
			return nil, fmt.Errorf("--ai-proxy is not supported by driver %q (refusing to bind key-injecting proxy on host network stack)", drv.Name())
		}
		aiListenAddr := fmt.Sprintf("127.0.0.1:%d", aiGuestPort)
		aiLn, lErr := netListenerProvider.ListenTCP(aiListenAddr)
		if lErr != nil {
			_ = inst.Stop(ctx)
			cleanupAIProxy()
			_ = mnt.Unmount()
			_ = ctrl.Close()
			cleanupEarly()
			return nil, fmt.Errorf("bind ai-proxy %s: %w", aiListenAddr, lErr)
		}
		if err := aiProxy.ServeListener(aiLn); err != nil {
			_ = aiLn.Close()
			_ = inst.Stop(ctx)
			cleanupAIProxy()
			_ = mnt.Unmount()
			_ = ctrl.Close()
			cleanupEarly()
			return nil, err
		}
	}

	if !ociForwarded {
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
					cleanupAIProxy()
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
				cleanupAIProxy()
				_ = mnt.Unmount()
				_ = ctrl.Close()
				cleanupEarly()
				return nil, fmt.Errorf("bind port forward %s -> %s:%d: %w", listen, rHost, fwd.RemotePort, bErr)
			}
		}
	}

	return &ManagedSession{
		SessionID:    cfg.SessionID,
		StateDir:     stateDir,
		MountDir:     mountDir,
		ShortRunDir:  shortRunDir,
		KeepStateDir: cfg.KeepStateDir,
		SessionInfo:  sessionInfo,
		AgentGuide:   agentGuideText,
		AIProxy:      aiProxy,
		Ctrl:         ctrl,
		Mount:        mnt,
		Instance:     inst,
	}, nil
}

// FetchAgentGuide connects to fusebox-agent long enough to negotiate session capabilities,
// renders AGENT_GUIDE.md without mounting FUSE or launching a sandbox container, and closes cleanly.
func FetchAgentGuide(ctx context.Context, cfg OrchestratorConfig) (string, error) {
	if cfg.SessionID == "" {
		cfg.SessionID = "sess-" + uuid.NewString()[:8]
	}
	if cfg.GuestWorkspace == "" {
		cfg.GuestWorkspace = "/workspace"
	}
	_, resolvedDriver, err := SelectDriverWithSocket(cfg.DriverName, cfg.OCIRuntime, cfg.OCISocket)
	if err != nil {
		return "", err
	}
	ctrl := fusefs.NewController(fusefs.ControllerConfig{
		ServerURL:      cfg.ServerURL,
		AuthToken:      cfg.AuthToken,
		SessionID:      cfg.SessionID,
		WorkspaceMount: cfg.GuestWorkspace,
		SimulatedRTT:   cfg.SimulatedRTT,
		Acceptor:       cfg.ReverseAcceptor,
	})
	if err := ctrl.Connect(ctx); err != nil {
		return "", fmt.Errorf("connect tunnel: %w", err)
	}
	info := BuildSessionInfo(cfg, resolvedDriver, ctrl.Capabilities())
	_ = ctrl.Close()
	return RenderAgentGuide(info), nil
}

func ociSocketPerm(ociUser, ociUserns string) os.FileMode {
	if strings.TrimSpace(ociUserns) != "" && strings.TrimSpace(ociUserns) != "host" && strings.TrimSpace(ociUserns) != "keep-id" {
		return 0o666
	}
	u := strings.TrimSpace(ociUser)
	if u == "" {
		return 0o600
	}
	expected := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	if u == expected || u == fmt.Sprintf("%d", os.Getuid()) {
		return 0o600
	}
	return 0o666
}

func (m *ManagedSession) Close() error {
	stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if m.Instance != nil {
		_ = m.Instance.Stop(stopCtx)
	}
	if m.AIProxy != nil {
		_ = m.AIProxy.Close()
	}
	var unmountErr error
	if m.Mount != nil {
		unmountErr = m.Mount.Unmount()
	}
	if m.Ctrl != nil {
		_ = m.Ctrl.Close()
	}
	if m.ShortRunDir != "" {
		_ = os.RemoveAll(m.ShortRunDir)
	}
	// Only remove StateDir after FUSE unmount succeeds so we never recurse into a live mount.
	if !m.KeepStateDir && unmountErr == nil && m.StateDir != "" {
		_ = os.RemoveAll(m.StateDir)
	}
	return nil
}

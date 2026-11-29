package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/devlink123/fuse-box/internal/sandbox"
)

type forwardList []string

func (f *forwardList) String() string { return strings.Join(*f, ",") }
func (f *forwardList) Set(v string) error {
	*f = append(*f, v)
	return nil
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type bindList []sandbox.BindMount

func (b *bindList) String() string {
	var parts []string
	for _, m := range *b {
		s := m.Host + ":" + m.Guest
		if m.ReadOnly {
			s += ":ro"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ",")
}

func (b *bindList) Set(v string) error {
	m, err := parseBind(v)
	if err != nil {
		return err
	}
	*b = append(*b, m)
	return nil
}

type agentBindList []sandbox.HostAgentBind

func (a *agentBindList) String() string {
	var parts []string
	for _, b := range *a {
		parts = append(parts, b.Name+"="+b.HostPath)
	}
	return strings.Join(parts, ",")
}

func (a *agentBindList) Set(v string) error {
	name, hostPath, ok := strings.Cut(strings.TrimSpace(v), "=")
	name = strings.TrimSpace(name)
	hostPath = strings.TrimSpace(hostPath)
	if !ok || name == "" || hostPath == "" {
		return fmt.Errorf("expected NAME=HOST_PATH (e.g. claude=/home/user/.local/share/claude)")
	}
	*a = append(*a, sandbox.HostAgentBind{Name: name, HostPath: hostPath})
	return nil
}

// sandboxCLIOptions captures parsed fusebox-sandbox CLI flags (excluding the driver re-exec hook).
type sandboxCLIOptions struct {
	Driver                   string
	ServerURL                string
	AuthToken                string
	SessionID                string
	StateRoot                string
	ProxyBash                string
	ClaudeDir                string
	Seccomp                  bool
	MemMB                    int
	CPUs                     float64
	OCIImage                 string
	OCISocket                string
	OCINetwork               string
	OCIUserns                string
	OCIUser                  string
	ExtraBinds               []sandbox.BindMount
	FirecrackerBin           string
	JailerBin                string
	AllowUnjailedFirecracker bool
	KernelImagePath          string
	RootfsImagePath          string
	VirtiofsdBin             string
	WorkspaceHostMount       string
	VirtioFSTag              string
	VsockControlPort         uint32
	VsockTunnelPort          uint32
	HostTunnelTarget         string
	HostTunnelToken          string
	SimulatedRTT             time.Duration
	ForwardPorts             []string
	Phase                    string
	AIAgentPrefixes          []string
	HostLocalPrefixes        []string
	HostLocalTools           []string
	KeepStateDir             bool
	MountHostAgents          bool
	HostAgentBinds           []sandbox.HostAgentBind
	Listen                   string
	ListenTLS                bool
	TLSCertFile              string
	TLSKeyFile               string
	InjectAgentGuide         bool
	PrintAgentPrompt         bool
	AIProxy                  bool
	AIProxyUpstream          string
	AIProxyPort              int
	AIProxyAllowHosts        []string
	AIProxyHeaders           []string
	AIProxyAllowPrivate      bool
	Command                  []string
}

func parseSandboxCLIArgs(args []string) (sandboxCLIOptions, error) {
	fs := flag.NewFlagSet("fusebox-sandbox", flag.ContinueOnError)
	fs.SetOutput(os.NewFile(0, os.DevNull))

	driver := fs.String("driver", "auto", "Sandbox backend: auto (docker -> kiri -> podman -> namespace), kiri, docker, podman, oci, namespace, or firecracker")
	serverURL := fs.String("server", "ws://127.0.0.1:8765/v1/tunnel", "Host Agent WebSocket tunnel URL")
	token := fs.String("token", os.Getenv("FUSEBOX_TOKEN"), "Tunnel Bearer authentication token")
	sessionID := fs.String("session", "", "Optional explicit session ID")
	stateRoot := fs.String("state-dir", "", "Host directory for session mounts and state")
	proxyBash := fs.String("proxy-bash", "", "Path to proxy-bash binary")
	claudeDir := fs.String("claude-dir", "", "Optional ~/.claude directory to sync via portable whitelist")
	seccomp := fs.Bool("seccomp", true, "Enable BPF/OCI seccomp syscall filter")
	memMB := fs.Int("memory-mb", 2048, "Sandbox memory limit in MiB")
	cpus := fs.Float64("cpus", 2.0, "Sandbox CPU limit")
	ociImage := fs.String("oci-image", "debian:bookworm-slim", "OCI container image")
	ociSocket := fs.String("oci-socket", "", "Optional explicit KIRI_SOCKET or Docker Unix socket")
	ociNetwork := fs.String("oci-network", "none", "OCI container network mode")
	ociUserns := fs.String("oci-userns", "", "OCI container userns mode")
	ociUser := fs.String("oci-user", "", "OCI container user (uid[:gid]), passed as kiri/docker run --user")
	fcBin := fs.String("fc-bin", "", "Firecracker VMM binary path")
	fcJailer := fs.String("fc-jailer", "", "Firecracker jailer binary path")
	fcAllowUnjailed := fs.Bool("fc-allow-unjailed", false, "Allow running Firecracker without jailer")
	fcKernel := fs.String("fc-kernel", "", "Firecracker vmlinux image path")
	fcRootfs := fs.String("fc-rootfs", "", "Firecracker ext4 rootfs image path")
	fcVirtiofsd := fs.String("fc-virtiofsd", "", "Path to virtiofsd binary for /workspace sharing")
	fcWorkspaceMount := fs.String("fc-workspace-mount", "", "Host directory exported into guest /workspace via virtiofsd")
	fcVirtiofsTag := fs.String("fc-virtiofs-tag", "", "Virtio-fs mount tag inside guest")
	fcControlVsockPort := fs.Uint("fc-control-vsock-port", uint(sandbox.DefaultVsockControlPort), "Guest->host vsock port for control socket bridge")
	fcTunnelVsockPort := fs.Uint("fc-tunnel-vsock-port", uint(sandbox.DefaultVsockTunnelPort), "Guest->host vsock port for tunnel bridge")
	fcTunnelTarget := fs.String("fc-tunnel-target", "", "Upstream Host Agent WebSocket URL for vsock tunnel bridge")
	fcTunnelToken := fs.String("fc-tunnel-token", "", "Bearer token for vsock tunnel bridge (never logged)")
	simRTT := fs.Duration("simulated-rtt", 0, "Simulated relay RTT latency")
	phase := fs.String("phase", "task", "Execution venue phase: task (default push-down) or setup (stay in container)")
	keepStateDir := fs.Bool("keep-state-dir", false, "Keep per-session state directory after exit for debugging")
	mountHostAgents := fs.Bool("mount-host-agents", true, "Automatically bind-mount host-installed AI agent binaries read-only under /opt/fusebox/agents (never binds $HOME or ~/.claude)")
	var agentBinds agentBindList
	fs.Var(&agentBinds, "agent-bind", "Explicitly bind a host-installed agent directory/binary read-only as NAME=HOST_PATH (repeatable)")
	var agentPrefixes, hostLocalPrefixes, hostLocalTools stringList
	fs.Var(&agentPrefixes, "agent-prefix", "AI agent path prefix kept in container (repeatable)")
	fs.Var(&hostLocalPrefixes, "host-local-prefix", "Host-local path prefix pushed down to fusebox-agent (repeatable)")
	fs.Var(&hostLocalTools, "host-local-tool", "Host-local tool name pushed down to fusebox-agent (repeatable)")
	var forwards forwardList
	fs.Var(&forwards, "forward", "Forward TCP port [localPort:]remotePort (repeatable)")
	var binds bindList
	fs.Var(&binds, "bind", "Bind a host path into the container as HOST:GUEST[:ro|rw] (repeatable)")
	listen := fs.String("listen", "", "Reverse-connect mode: listen on ADDR (e.g. 0.0.0.0:8765) for an outbound 'fusebox-agent connect' instead of dialing --server")
	listenTLS := fs.Bool("listen-tls", true, "Serve --listen over TLS (wss://); a persistent self-signed certificate is created in ~/.config/fusebox unless --tls-cert/--tls-key are given")
	tlsCert := fs.String("tls-cert", "", "PEM certificate for --listen")
	tlsKey := fs.String("tls-key", "", "PEM private key for --listen")
	injectAgentGuide := fs.Bool("inject-agent-guide", false, "Append a compact pointer to /opt/fusebox/AGENT_GUIDE.md into session-private /home/sandbox/.claude/CLAUDE.md")
	printAgentPrompt := fs.Bool("print-agent-prompt", false, "Connect to fusebox-agent, print the generated AGENT_GUIDE.md prompt to stdout, and exit")
	aiProxy := fs.Bool("ai-proxy", false, "Enable sandbox-external allowlisted AI API proxy (works with --oci-network none; auto-reads & scrubs credentials from --claude-dir/settings.json)")
	aiProxyUpstream := fs.String("ai-proxy-upstream", "", "Upstream AI API base URL for --ai-proxy (e.g. https://open.bigmodel.cn/api/anthropic; implies --ai-proxy)")
	aiProxyPort := fs.Int("ai-proxy-port", sandbox.DefaultAIProxyGuestPort, "Container loopback TCP port for --ai-proxy")
	var aiProxyAllowHosts, aiProxyHeaders stringList
	fs.Var(&aiProxyAllowHosts, "ai-proxy-allow-host", "Additional allowlisted upstream host for --ai-proxy (repeatable)")
	fs.Var(&aiProxyHeaders, "ai-proxy-header", "Header injected outside the sandbox by --ai-proxy as KEY=VALUE or KEY=env:ENV_VAR (repeatable)")
	aiProxyAllowPrivate := fs.Bool("ai-proxy-allow-private", false, "Allow --ai-proxy upstream to resolve to loopback/LAN/CGNAT IPs (opt-in for private gateways)")

	if err := fs.Parse(args); err != nil {
		return sandboxCLIOptions{}, err
	}
	serverSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "server" {
			serverSet = true
		}
	})
	if strings.TrimSpace(*listen) != "" {
		if serverSet {
			return sandboxCLIOptions{}, fmt.Errorf("--listen and --server are mutually exclusive")
		}
		if (*tlsCert == "") != (*tlsKey == "") {
			return sandboxCLIOptions{}, fmt.Errorf("--tls-cert and --tls-key must be given together")
		}
		if !*listenTLS && *tlsCert != "" {
			return sandboxCLIOptions{}, fmt.Errorf("--tls-cert/--tls-key conflict with --listen-tls=false")
		}
	} else if *tlsCert != "" || *tlsKey != "" {
		return sandboxCLIOptions{}, fmt.Errorf("--tls-cert/--tls-key require --listen")
	}

	switch strings.ToLower(strings.TrimSpace(*phase)) {
	case "", "task":
		*phase = "task"
	case "setup":
		*phase = "setup"
	default:
		return sandboxCLIOptions{}, fmt.Errorf("invalid --phase %q (expected task or setup)", *phase)
	}

	opts := sandboxCLIOptions{
		Driver:                   *driver,
		ServerURL:                *serverURL,
		AuthToken:                *token,
		SessionID:                *sessionID,
		StateRoot:                *stateRoot,
		ProxyBash:                *proxyBash,
		ClaudeDir:                *claudeDir,
		Seccomp:                  *seccomp,
		MemMB:                    *memMB,
		CPUs:                     *cpus,
		OCIImage:                 *ociImage,
		OCISocket:                *ociSocket,
		OCINetwork:               *ociNetwork,
		OCIUserns:                *ociUserns,
		OCIUser:                  *ociUser,
		ExtraBinds:               binds,
		FirecrackerBin:           *fcBin,
		JailerBin:                *fcJailer,
		AllowUnjailedFirecracker: *fcAllowUnjailed,
		KernelImagePath:          *fcKernel,
		RootfsImagePath:          *fcRootfs,
		VirtiofsdBin:             *fcVirtiofsd,
		WorkspaceHostMount:       *fcWorkspaceMount,
		VirtioFSTag:              *fcVirtiofsTag,
		VsockControlPort:         uint32(*fcControlVsockPort),
		VsockTunnelPort:          uint32(*fcTunnelVsockPort),
		HostTunnelTarget:         *fcTunnelTarget,
		HostTunnelToken:          *fcTunnelToken,
		SimulatedRTT:             *simRTT,
		ForwardPorts:             forwards,
		Phase:                    *phase,
		AIAgentPrefixes:          agentPrefixes,
		HostLocalPrefixes:        hostLocalPrefixes,
		HostLocalTools:           hostLocalTools,
		KeepStateDir:             *keepStateDir,
		MountHostAgents:          *mountHostAgents,
		HostAgentBinds:           agentBinds,
		Listen:                   strings.TrimSpace(*listen),
		ListenTLS:                *listenTLS,
		TLSCertFile:              *tlsCert,
		TLSKeyFile:               *tlsKey,
		InjectAgentGuide:         *injectAgentGuide,
		PrintAgentPrompt:         *printAgentPrompt,
		AIProxy:                  *aiProxy || strings.TrimSpace(*aiProxyUpstream) != "",
		AIProxyUpstream:          strings.TrimSpace(*aiProxyUpstream),
		AIProxyPort:              *aiProxyPort,
		AIProxyAllowHosts:        aiProxyAllowHosts,
		AIProxyHeaders:           aiProxyHeaders,
		AIProxyAllowPrivate:      *aiProxyAllowPrivate,
		Command:                  fs.Args(),
	}
	if len(opts.Command) == 0 {
		opts.Command = []string{"bash"}
	}
	if opts.VsockControlPort == 0 {
		opts.VsockControlPort = sandbox.DefaultVsockControlPort
	}
	if opts.VsockTunnelPort == 0 {
		opts.VsockTunnelPort = sandbox.DefaultVsockTunnelPort
	}
	if opts.VirtioFSTag == "" {
		opts.VirtioFSTag = sandbox.DefaultVirtioFSTag
	}
	return opts, nil
}

func (o sandboxCLIOptions) OrchestratorConfig() (sandbox.OrchestratorConfig, error) {
	var fwdRules []sandbox.PortForwardRule
	for _, raw := range o.ForwardPorts {
		lp, rp, err := parseFwd(raw)
		if err != nil {
			return sandbox.OrchestratorConfig{}, fmt.Errorf("invalid --forward %q: %w", raw, err)
		}
		fwdRules = append(fwdRules, sandbox.PortForwardRule{
			LocalListen: fmt.Sprintf("127.0.0.1:%d", lp),
			RemoteHost:  "127.0.0.1",
			RemotePort:  rp,
		})
	}
	var aiHeaders map[string]string
	if len(o.AIProxyHeaders) > 0 {
		aiHeaders = make(map[string]string, len(o.AIProxyHeaders))
		for _, raw := range o.AIProxyHeaders {
			k, v, ok := strings.Cut(raw, "=")
			k = strings.TrimSpace(k)
			if !ok || k == "" {
				return sandbox.OrchestratorConfig{}, fmt.Errorf("invalid --ai-proxy-header %q (expected KEY=VALUE or KEY=env:VAR)", raw)
			}
			if strings.HasPrefix(v, "env:") {
				envName := strings.TrimSpace(strings.TrimPrefix(v, "env:"))
				val, present := os.LookupEnv(envName)
				if !present {
					return sandbox.OrchestratorConfig{}, fmt.Errorf("--ai-proxy-header %s references unset env %q", k, envName)
				}
				v = val
			}
			aiHeaders[k] = v
		}
	}
	return sandbox.OrchestratorConfig{
		DriverName:      o.Driver,
		StateRootDir:    o.StateRoot,
		SessionID:       o.SessionID,
		ServerURL:       o.ServerURL,
		AuthToken:       o.AuthToken,
		ProxyBashBin:    o.ProxyBash,
		ClaudeGlobalSrc: o.ClaudeDir,
		GuestWorkspace:  "/workspace",
		EnableSeccomp:   o.Seccomp,
		Limits: sandbox.ResourceLimits{
			MemoryMB: o.MemMB,
			CPUs:     o.CPUs,
			MaxPIDs:  256,
		},
		ForwardPorts:               fwdRules,
		OCIImage:                   o.OCIImage,
		OCISocket:                  o.OCISocket,
		OCINetwork:                 o.OCINetwork,
		OCIUserns:                  o.OCIUserns,
		OCIUser:                    o.OCIUser,
		ExtraBinds:                 o.ExtraBinds,
		FirecrackerBin:             o.FirecrackerBin,
		JailerBin:                  o.JailerBin,
		AllowUnjailedFirecracker:   o.AllowUnjailedFirecracker,
		KernelImagePath:            o.KernelImagePath,
		RootfsImagePath:            o.RootfsImagePath,
		VirtiofsdBin:               o.VirtiofsdBin,
		WorkspaceHostMount:         o.WorkspaceHostMount,
		VirtioFSTag:                o.VirtioFSTag,
		VsockControlPort:           o.VsockControlPort,
		VsockTunnelPort:            o.VsockTunnelPort,
		HostTunnelTarget:           o.HostTunnelTarget,
		HostTunnelToken:            o.HostTunnelToken,
		SimulatedRTT:               o.SimulatedRTT,
		Phase:                      o.Phase,
		AIAgentPrefixes:            o.AIAgentPrefixes,
		HostLocalPrefixes:          o.HostLocalPrefixes,
		HostLocalTools:             o.HostLocalTools,
		KeepStateDir:               o.KeepStateDir,
		DisableAutoMountHostAgents: !o.MountHostAgents,
		HostAgentBinds:             o.HostAgentBinds,
		InjectAgentGuide:           o.InjectAgentGuide,
		AIProxy: sandbox.AIProxyConfig{
			Enabled:              o.AIProxy,
			UpstreamURL:          o.AIProxyUpstream,
			AllowedHosts:         o.AIProxyAllowHosts,
			GuestPort:            o.AIProxyPort,
			InjectHeaders:        aiHeaders,
			AllowPrivateUpstream: o.AIProxyAllowPrivate,
		},
	}, nil
}

// parseBind parses HOST:GUEST[:ro|rw]. Guest must be an absolute POSIX path.
// A Windows drive-letter host path (C:\dir:/guest:ro) is accepted.
func parseBind(s string) (sandbox.BindMount, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return sandbox.BindMount{}, fmt.Errorf("expected HOST:GUEST[:ro|rw]")
	}
	parts := strings.Split(s, ":")
	if len(parts) < 2 {
		return sandbox.BindMount{}, fmt.Errorf("expected HOST:GUEST[:ro|rw]")
	}
	ro := false
	last := strings.ToLower(parts[len(parts)-1])
	if last == "ro" || last == "rw" {
		ro = last == "ro"
		parts = parts[:len(parts)-1]
	} else if last != "" && !strings.HasPrefix(parts[len(parts)-1], "/") && !strings.ContainsAny(parts[len(parts)-1], `\/`) {
		return sandbox.BindMount{}, fmt.Errorf("unknown bind mode %q, want ro or rw", parts[len(parts)-1])
	}
	if len(parts) < 2 {
		return sandbox.BindMount{}, fmt.Errorf("expected HOST:GUEST[:ro|rw]")
	}
	var host, guest string
	if len(parts) >= 3 && len(parts[0]) == 1 {
		c := parts[0][0]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
			host = parts[0] + ":" + parts[1]
			guest = strings.Join(parts[2:], ":")
		}
	}
	if host == "" {
		host = parts[0]
		guest = strings.Join(parts[1:], ":")
	}
	if host == "" || guest == "" {
		return sandbox.BindMount{}, fmt.Errorf("bind host and guest paths must be non-empty")
	}
	if !strings.HasPrefix(guest, "/") {
		return sandbox.BindMount{}, fmt.Errorf("bind guest path must be absolute")
	}
	return sandbox.BindMount{Host: host, Guest: guest, ReadOnly: ro}, nil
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

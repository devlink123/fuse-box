package sandbox

import (
	"context"
	"io"
	"net"

	"github.com/devlink123/fuse-box/internal/protocol"
)

type ResourceLimits struct {
	MemoryMB int     `yaml:"memory_mb" json:"memory_mb"`
	CPUs     float64 `yaml:"cpus" json:"cpus"`
	MaxPIDs  int     `yaml:"max_pids" json:"max_pids"`
}

// BindMount is a host-to-guest bind for the OCI/Kiri driver (and a documented
// hook for agent home, PATH, and config dirs).
type BindMount struct {
	Host     string
	Guest    string
	ReadOnly bool
}

type SessionSpec struct {
	SessionID       string
	SessionStateDir string // Host staging dir holding mount/, vproc/, shims/, home/, tmp/, ctrl.sock
	FUSEMountDir    string // Host FUSE mountpoint bind-mounted to /workspace in sandbox
	VProcDir        string // Host synthetic /proc and /sys staging dir
	ShimDir         string // Host shim dir containing proxy-bash symlinks
	ProxyBashBin    string // Path to compiled proxy-bash binary
	ControlSock     string // Host path to Controller Unix domain socket
	GuestWorkspace  string // Target workspace path inside sandbox (default "/workspace")
	HostMetrics     protocol.HostMetrics
	Limits          ResourceLimits
	ExtraEnv        map[string]string
	EnableSeccomp   bool

	// OCI (Docker / Kiri / Podman) specific options.
	OCIRuntime string // "auto", "kiri", "docker", "podman"
	OCIImage   string // default "debian:bookworm-slim" or "ubuntu:24.04"
	OCISocket  string // optional explicit KIRI_SOCKET or DOCKER_HOST unix socket
	OCINetwork string // default "none" (isolated loopback-only container netns)
	OCIUserns  string // default "keep-id" on podman, "host" on kiri, omitted on docker unless explicitly set
	// OCIUser is passed as `kiri/docker run --user`. Empty uses the current host uid:gid.
	// Agent CLIs such as Claude Code refuse --dangerously-skip-permissions as root.
	OCIUser string

	// ExtraBinds is the hook for in-container agent setup: additional host
	// paths (binaries, config dirs, toolchains) bind-mounted into the guest.
	// Secrets must be injected by the caller; this field only carries paths.
	ExtraBinds []BindMount
	// ExtraPathDirs lists additional read-only guest bin directories (e.g. /opt/fusebox/agents/node/bin)
	// appended to guest PATH right after /opt/fusebox/shims and /home/sandbox/.local/bin.
	ExtraPathDirs []string
	// OCINetBridges lists "127.0.0.1:PORT=/opt/fusebox/run/<sock>" specs bridged inside `--oci-network none`
	// containers by `/opt/fusebox/shims/proxy-bash --net-bridge`.
	OCINetBridges []string

	// Firecracker specific options.
	FirecrackerBin           string
	JailerBin                string
	AllowUnjailedFirecracker bool
	KernelImagePath          string
	RootfsImagePath          string
	ScratchImagePath         string
	VsockCID                 uint32

	// Firecracker zero-NIC KVM bridge options.
	VirtiofsdBin       string // Optional host virtiofsd binary path for /workspace sharing
	WorkspaceHostMount string // Optional host directory to export via virtiofsd (defaults to FUSEMountDir)
	VirtioFSSockPath   string // Optional explicit vhost-user-fs Unix socket path
	VirtioFSTag        string // Virtio-fs mount tag inside guest (default "workspace")
	VirtioFSCache      string // virtiofsd --cache mode: "auto", "always", "never" (default "auto")
	VirtioFSSandbox    string // virtiofsd --sandbox mode: "namespace", "chroot", "none" (default "namespace")
	VsockControlPort   uint32 // Guest->host vsock port for ControlSocket bridge (default 5001)
	VsockTunnelPort    uint32 // Guest->host vsock port for authenticating tunnel bridge (default 5002)
	HostTunnelTarget   string // Optional upstream Host Agent WebSocket URL (e.g. "ws://127.0.0.1:8765/v1/tunnel")
	HostTunnelToken    string // Host-side bearer token injected ONLY by host VsockTunnelBridge (never passed to guest)
}

type ExecRequest struct {
	Command []string
	Cwd     string
	Env     map[string]string
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
}

// Instance represents a running isolated session sandbox or microVM.
type Instance interface {
	ID() string
	DriverName() string
	Exec(ctx context.Context, req ExecRequest) (exitCode int, err error)
	Stop(ctx context.Context) error
}

// SandboxNetListener is optionally implemented by sandbox instances that own an isolated
// network namespace (such as NamespaceDriver) so port-forward listeners bind inside the
// guest network namespace rather than on the host network stack.
type SandboxNetListener interface {
	ListenTCP(listenAddr string) (net.Listener, error)
}

// Driver provisions an isolated environment for running Cloud Code against a FUSE-mounted workspace.
type Driver interface {
	Name() string
	Start(ctx context.Context, spec SessionSpec) (Instance, error)
}

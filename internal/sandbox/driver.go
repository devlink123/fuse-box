package sandbox

import (
	"context"
	"io"

	"github.com/devlink123/fuse-box/internal/protocol"
)

type ResourceLimits struct {
	MemoryMB int     `yaml:"memory_mb" json:"memory_mb"`
	CPUs     float64 `yaml:"cpus" json:"cpus"`
	MaxPIDs  int     `yaml:"max_pids" json:"max_pids"`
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

	// Firecracker specific options.
	FirecrackerBin    string
	JailerBin         string
	KernelImagePath   string
	RootfsImagePath   string
	VsockCID          uint32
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

// Driver provisions an isolated environment for running Cloud Code against a FUSE-mounted workspace.
type Driver interface {
	Name() string
	Start(ctx context.Context, spec SessionSpec) (Instance, error)
}

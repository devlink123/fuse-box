package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/devlink123/fuse-box/internal/bashproxy"
)

// OCIDriver runs Cloud Code inside a hardened Kiri, Docker, or Podman container
// with FUSE /workspace, synthetic /proc files, proxy-bash shims, and seccomp enforcement.
type OCIDriver struct {
	PreferredRuntime string // "auto", "kiri", "docker", "podman"
}

func NewOCIDriver(preferred string) *OCIDriver {
	if preferred == "" {
		preferred = "auto"
	}
	return &OCIDriver{PreferredRuntime: preferred}
}

func (d *OCIDriver) Name() string { return "oci" }

// DetectOCIRuntime selects a CLI. Auto tries Docker, then Kiri, then Podman.
// Explicit Kiri selection can use the Docker CLI against the Kiri socket.
func DetectOCIRuntime(pref, explicitSocket string) (cliBin string, envExtra []string, err error) {
	checkRuntime := func(name string) (string, []string, bool) {
		switch name {
		case "kiri":
			// Match Kiri’s client socket search order on Linux.
			sock := explicitSocket
			if sock == "" {
				sock = os.Getenv("KIRI_SOCKET")
			}
			if sock == "" && runtime.GOOS == "linux" {
				const serviceSocket = "/run/kiri/docker.sock"
				if st, err := os.Stat(serviceSocket); err == nil && st.Mode()&os.ModeSocket != 0 {
					sock = serviceSocket
				}
			}
			if sock == "" {
				if home, hErr := os.UserHomeDir(); hErr == nil {
					sock = filepath.Join(home, ".kiri", "run", "docker.sock")
				}
			}
			if sock != "" {
				if st, sErr := os.Stat(sock); sErr == nil && st.Mode()&os.ModeSocket != 0 {
					if dp, dErr := exec.LookPath("docker"); dErr == nil {
						return dp, []string{"DOCKER_CONTEXT=", "DOCKER_HOST=unix://" + sock}, true
					}
				}
			}
			if p, lErr := exec.LookPath("kiri"); lErr == nil {
				var env []string
				if explicitSocket != "" {
					env = append(env, "KIRI_SOCKET="+explicitSocket)
				}
				return p, env, true
			}
		case "docker":
			if p, lErr := exec.LookPath("docker"); lErr == nil {
				var env []string
				if explicitSocket != "" {
					env = append(env, "DOCKER_CONTEXT=", "DOCKER_HOST=unix://"+explicitSocket)
				}
				return p, env, true
			}
		case "podman":
			if p, lErr := exec.LookPath("podman"); lErr == nil {
				return p, nil, true
			}
		}
		return "", nil, false
	}

	if pref != "" && pref != "auto" {
		if bin, env, ok := checkRuntime(pref); ok {
			return bin, env, nil
		}
		return "", nil, fmt.Errorf("requested OCI runtime %q not found", pref)
	}

	for _, candidate := range []string{"docker", "kiri", "podman"} {
		if bin, env, ok := checkRuntime(candidate); ok {
			return bin, env, nil
		}
	}
	return "", nil, fmt.Errorf("no OCI container runtime found (checked docker, kiri, ~/.kiri/run/docker.sock, podman)")
}

// WriteOCISeccompProfile writes a Docker/Kiri-compatible seccomp profile blocking AF_VSOCK, io_uring_*, mount, ptrace, and kexec.
func WriteOCISeccompProfile(dstPath string) error {
	profile := map[string]any{
		"defaultAction": "SCMP_ACT_ALLOW",
		"architectures": []string{"SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"},
		"syscalls": []map[string]any{
			{
				"names": []string{
					"mount", "umount2", "pivot_root", "ptrace", "kexec_load", "kexec_file_load",
					"reboot", "swapon", "swapoff", "init_module", "finit_module", "delete_module",
					"io_uring_setup", "io_uring_enter", "io_uring_register",
					"open_tree", "move_mount", "fsopen", "fsconfig", "fsmount", "fspick",
					"mount_setattr", "open_tree_attr",
				},
				"action":   "SCMP_ACT_ERRNO",
				"errnoRet": 1,
			},
			{
				// Block socket(AF_VSOCK, ...) to prevent container-to-host vsock escape (Kiri security boundary).
				"names":    []string{"socket"},
				"action":   "SCMP_ACT_ERRNO",
				"errnoRet": 97, // EAFNOSUPPORT
				"args": []map[string]any{
					{"index": 0, "value": 40, "op": "SCMP_CMP_EQ"},
				},
			},
		},
	}
	raw, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(dstPath, raw, 0644)
}

// BuildOCIRunArgs constructs hardened `docker/kiri/podman run -d` arguments for a session container.
func BuildOCIRunArgs(spec SessionSpec, containerName, seccompPath, stagedShimDir string) []string {
	image := spec.OCIImage
	if image == "" {
		image = "debian:bookworm-slim"
	}
	ws := spec.GuestWorkspace
	if ws == "" {
		ws = "/workspace"
	}
	hn := spec.HostMetrics.Hostname
	if hn == "" {
		hn = "fusebox-sandbox"
	}
	tz := spec.HostMetrics.Timezone
	if tz == "" {
		tz = "UTC"
	}
	memMB := spec.Limits.MemoryMB
	if memMB <= 0 {
		memMB = 2048
	}
	cpus := spec.Limits.CPUs
	if cpus <= 0 {
		cpus = 2.0
	}
	maxPIDs := spec.Limits.MaxPIDs
	if maxPIDs <= 0 {
		maxPIDs = 256
	}
	netMode := spec.OCINetwork
	if netMode == "" {
		netMode = "none"
	}
	usernsMode := spec.OCIUserns
	if usernsMode == "" {
		switch spec.OCIRuntime {
		case "podman":
			usernsMode = "keep-id"
		case "kiri":
			// Kiri 0.2.2's docker-compatible CLI rejects --userns private/keep-id
			// ("invalid USER mode"). --userns host is accepted and matches omit.
			usernsMode = "host"
		default:
			// Standard Docker Engine rejects `--userns private` (only `host` or omitting
			// `--userns` is valid; daemon-level userns-remap still applies when omitted).
			usernsMode = ""
		}
	}

	user := spec.OCIUser
	if user == "" {
		user = fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	}

	guestPath := "/opt/fusebox/shims:/home/sandbox/.local/bin"
	for _, p := range spec.ExtraPathDirs {
		if p != "" {
			guestPath += ":" + p
		}
	}
	guestPath += ":/usr/local/bin:/usr/bin:/bin"

	args := []string{
		"run", "-d", "--init",
		"--name", containerName,
		"--hostname", hn,
		"--network", netMode,
	}
	if usernsMode != "" {
		args = append(args, "--userns", usernsMode)
	}
	args = append(args,
		"--user", user,
		"--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--security-opt", "seccomp="+seccompPath,
		"--pids-limit", strconv.Itoa(maxPIDs),
		"--memory", fmt.Sprintf("%dm", memMB),
		"--cpus", fmt.Sprintf("%.2f", cpus),
		"--workdir", ws,
		"-e", "HOME=/home/sandbox",
		"-e", "TMPDIR=/tmp",
		"-e", "PATH="+guestPath,
		"-e", "TZ="+tz,
		"-e", bashproxy.EnvWorkspaceMount+"="+ws,
		"-e", bashproxy.EnvRealBash+"=/bin/bash",
		"-v", fmt.Sprintf("%s:%s:rw", spec.FUSEMountDir, ws),
		"-v", fmt.Sprintf("%s:/opt/fusebox/shims:ro", stagedShimDir),
	)

	stagedHome := ""
	if spec.SessionStateDir != "" {
		candidate := filepath.Join(spec.SessionStateDir, "home")
		if st, err := os.Stat(candidate); err == nil && st.IsDir() {
			stagedHome = candidate
		}
	}
	if stagedHome != "" {
		args = append(args, "-v", fmt.Sprintf("%s:/home/sandbox:rw", stagedHome))
	} else {
		args = append(args, "--tmpfs", "/home/sandbox:rw,nosuid,size=64m")
	}

	if spec.ControlSock != "" {
		sockDir := filepath.Dir(spec.ControlSock)
		guestSock := "/opt/fusebox/run/" + filepath.Base(spec.ControlSock)
		args = append(args,
			"-v", fmt.Sprintf("%s:/opt/fusebox/run:ro", sockDir),
			"-e", bashproxy.EnvControlSock+"="+guestSock,
		)
	}

	for _, b := range spec.ExtraBinds {
		if b.Host == "" || b.Guest == "" {
			continue
		}
		mode := "rw"
		if b.ReadOnly {
			mode = "ro"
		}
		args = append(args, "-v", fmt.Sprintf("%s:%s:%s", b.Host, b.Guest, mode))
	}

	if spec.VProcDir != "" {
		for _, pf := range []string{"cpuinfo", "meminfo", "uptime", "loadavg"} {
			src := filepath.Join(spec.VProcDir, "proc", pf)
			if _, err := os.Stat(src); err == nil {
				args = append(args, "-v", fmt.Sprintf("%s:/proc/%s:ro", src, pf))
			}
		}
	}

	for k, v := range spec.ExtraEnv {
		args = append(args, "-e", k+"="+v)
	}

	if len(spec.OCINetBridges) > 0 {
		args = append(args, image, "/opt/fusebox/shims/proxy-bash", "--net-bridge")
		args = append(args, spec.OCINetBridges...)
	} else {
		args = append(args, image, "sleep", "infinity")
	}
	return args
}

func (d *OCIDriver) Start(ctx context.Context, spec SessionSpec) (Instance, error) {
	pref := spec.OCIRuntime
	if pref == "" {
		pref = d.PreferredRuntime
	}
	cliBin, envExtra, err := DetectOCIRuntime(pref, spec.OCISocket)
	if err != nil {
		return nil, err
	}
	// A Docker context or socket can point to Kiri. Probe the server when its
	// identity determines the user namespace mode or the caller requested Kiri.
	engine := filepath.Base(cliBin)
	if engine == "docker" && (pref == "kiri" || spec.OCIUserns != "host") {
		cmd := exec.CommandContext(ctx, cliBin, "version", "--format", "{{json .Server}}")
		cmd.Env = append(os.Environ(), envExtra...)
		out, err := cmd.Output()
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				return nil, fmt.Errorf("identify OCI engine: %w (%s)", err, strings.TrimSpace(string(exitErr.Stderr)))
			}
			return nil, fmt.Errorf("identify OCI engine: %w", err)
		}
		var server struct {
			Platform struct{ Name string }
		}
		if err := json.Unmarshal(out, &server); err != nil {
			return nil, fmt.Errorf("identify OCI engine platform: %w", err)
		}
		if strings.EqualFold(server.Platform.Name, "Kiri") {
			engine = "kiri"
		} else if pref == "kiri" {
			return nil, fmt.Errorf("requested Kiri, but the selected socket reports OCI platform %q", server.Platform.Name)
		}
	}
	if engine == "kiri" && spec.OCIUserns != "" && spec.OCIUserns != "host" {
		return nil, fmt.Errorf("Kiri lacks private user namespace support. Choose a runtime with user namespace support or explicitly select --oci-userns host to share the runtime host's user namespace")
	}
	spec.OCIRuntime = engine

	// Docker-compatible CLIs interpret relative volume sources as volume names.
	// Resolve the session's host paths before handing them to the runtime.
	for _, path := range []*string{&spec.SessionStateDir, &spec.FUSEMountDir, &spec.ControlSock, &spec.VProcDir} {
		if *path != "" {
			abs, err := filepath.Abs(*path)
			if err != nil {
				return nil, err
			}
			*path = abs
		}
	}
	seccompPath := filepath.Join(spec.SessionStateDir, "oci-seccomp.json")
	if err := WriteOCISeccompProfile(seccompPath); err != nil {
		return nil, err
	}

	stagedShims := filepath.Join(spec.SessionStateDir, "oci_shims")
	if err := os.MkdirAll(stagedShims, 0755); err != nil {
		return nil, err
	}
	if spec.ProxyBashBin != "" {
		rawBin, err := os.ReadFile(spec.ProxyBashBin)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(stagedShims, "proxy-bash"), rawBin, 0755); err != nil {
			return nil, err
		}
		for _, name := range bashproxy.DefaultShimNames {
			dst := filepath.Join(stagedShims, name)
			_ = os.Remove(dst)
			if err := os.Symlink("proxy-bash", dst); err != nil {
				return nil, err
			}
		}
	}

	containerName := "fusebox-" + spec.SessionID
	runArgs := BuildOCIRunArgs(spec, containerName, seccompPath, stagedShims)
	cmd := exec.CommandContext(ctx, cliBin, runArgs...)
	cmd.Env = append(os.Environ(), envExtra...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%s run failed: %w (%s)", filepath.Base(cliBin), err, string(out))
	}

	return &ociInstance{
		id:            spec.SessionID,
		cliBin:        cliBin,
		envExtra:      envExtra,
		containerName: containerName,
	}, nil
}

type ociInstance struct {
	id            string
	cliBin        string
	envExtra      []string
	containerName string
}

func (i *ociInstance) ID() string         { return i.id }
func (i *ociInstance) DriverName() string { return "oci" }

func (i *ociInstance) Exec(ctx context.Context, req ExecRequest) (int, error) {
	args := []string{"exec"}
	if req.Stdin != nil {
		args = append(args, "-i")
	}
	if req.Cwd != "" {
		args = append(args, "-w", req.Cwd)
	}
	for k, v := range req.Env {
		args = append(args, "-e", k+"="+v)
	}
	args = append(args, i.containerName)
	args = append(args, req.Command...)

	cmd := exec.CommandContext(ctx, i.cliBin, args...)
	cmd.Env = append(os.Environ(), i.envExtra...)
	cmd.Stdin = req.Stdin
	cmd.Stdout = req.Stdout
	cmd.Stderr = req.Stderr
	if err := cmd.Run(); err != nil {
		if cmd.ProcessState != nil {
			return cmd.ProcessState.ExitCode(), nil
		}
		return 125, err
	}
	return 0, nil
}

func (i *ociInstance) Stop(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, i.cliBin, "rm", "-f", i.containerName)
	cmd.Env = append(os.Environ(), i.envExtra...)
	_, err := cmd.CombinedOutput()
	return err
}

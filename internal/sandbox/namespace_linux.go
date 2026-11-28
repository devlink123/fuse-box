//go:build linux

package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/devlink123/fuse-box/internal/bashproxy"
)

const envSandboxInitPayload = "FUSEBOX_INTERNAL_NS_INIT"

type nsInitPayload struct {
	RootfsDir      string   `json:"rootfs_dir"`
	FUSEMountDir   string   `json:"fuse_mount_dir"`
	VProcDir       string   `json:"vproc_dir"`
	ShimDir        string   `json:"shim_dir"`
	ControlSock    string   `json:"control_sock"`
	HomeDir        string   `json:"home_dir"`
	TmpDir         string   `json:"tmp_dir"`
	GuestWorkspace string   `json:"guest_workspace"`
	Hostname       string   `json:"hostname"`
	Cwd            string   `json:"cwd"`
	Command        []string `json:"command"`
	Env            []string `json:"env"`
	EnableSeccomp  bool     `json:"enable_seccomp"`
}

// RunSandboxInitIfRequested intercepts the internal namespace-init re-exec entrypoint when FUSEBOX_INTERNAL_NS_INIT is set.
// Call this at the top of main() in binaries/tests that spawn NamespaceDriver.
func RunSandboxInitIfRequested() {
	raw := os.Getenv(envSandboxInitPayload)
	if raw == "" {
		return
	}
	_ = os.Unsetenv(envSandboxInitPayload)

	var cfg nsInitPayload
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "fusebox-ns-init: decode config: %v\n", err)
		os.Exit(125)
	}
	if err := setupNamespaceRootAndExec(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "fusebox-ns-init: %v\n", err)
		os.Exit(125)
	}
}

// remountReadonly remounts an existing bind mount read-only. The error is fatal:
// a writable host /usr or /etc inside the sandbox would let the guest tamper with
// any host files the mapped UID can write.
func remountReadonly(dst string) error {
	flags := uintptr(syscall.MS_BIND | syscall.MS_REMOUNT | syscall.MS_RDONLY | syscall.MS_REC)
	if err := syscall.Mount("", dst, "", flags, ""); err != nil {
		return fmt.Errorf("remount %s read-only: %w", dst, err)
	}
	return nil
}

func setupNamespaceRootAndExec(cfg nsInitPayload) error {
	// 1. Set UTS hostname to match the user's Host PC.
	if cfg.Hostname != "" {
		_ = syscall.Sethostname([]byte(cfg.Hostname))
	}

	// 2. Ensure mount changes stay private to this mount namespace.
	_ = syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, "")

	newRoot := cfg.RootfsDir
	if err := os.MkdirAll(newRoot, 0755); err != nil {
		return fmt.Errorf("mkdir rootfs: %w", err)
	}
	// Make newRoot a mount point so pivot_root succeeds.
	if err := syscall.Mount(newRoot, newRoot, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("bind rootfs: %w", err)
	}

	// 3. Bind-mount minimal read-only system runtime directories (/usr, /bin, /sbin, /lib, /lib64, /etc).
	// Notice host /home, /root, /srv, /var, /opt, /cursor, and host /workspace are NOT mounted into newRoot!
	for _, sysDir := range []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"} {
		info, err := os.Lstat(sysDir)
		if err != nil {
			continue
		}
		dst := filepath.Join(newRoot, strings.TrimPrefix(sysDir, "/"))
		if info.Mode()&os.ModeSymlink != 0 {
			target, rErr := os.Readlink(sysDir)
			if rErr == nil {
				_ = os.Remove(dst)
				_ = os.Symlink(target, dst)
			}
			continue
		}
		if err := os.MkdirAll(dst, 0755); err != nil {
			return err
		}
		if err := syscall.Mount(sysDir, dst, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
			return fmt.Errorf("bind %s: %w", sysDir, err)
		}
		// Remount read-only so sandbox cannot tamper with OS binaries or /etc.
		if err := remountReadonly(dst); err != nil {
			return err
		}
	}

	// 4. Bind minimal safe /dev nodes (/dev/null, /dev/zero, /dev/random, /dev/urandom) — NO host block/serial/fuse devices!
	devRoot := filepath.Join(newRoot, "dev")
	if err := os.MkdirAll(devRoot, 0755); err != nil {
		return err
	}
	for _, devName := range []string{"null", "zero", "random", "urandom"} {
		srcDev := filepath.Join("/dev", devName)
		if _, err := os.Stat(srcDev); err != nil {
			continue
		}
		dstDev := filepath.Join(devRoot, devName)
		if f, err := os.OpenFile(dstDev, os.O_CREATE|os.O_RDWR, 0666); err == nil {
			_ = f.Close()
			_ = syscall.Mount(srcDev, dstDev, "", syscall.MS_BIND, "")
		}
	}

	// 5. Mount isolated /proc for this PID namespace, then overlay synthetic Host PC cpuinfo/meminfo/uptime/loadavg!
	procRoot := filepath.Join(newRoot, "proc")
	if err := os.MkdirAll(procRoot, 0555); err != nil {
		return err
	}
	if err := syscall.Mount("proc", procRoot, "proc", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err == nil {
		for _, vfile := range []string{"cpuinfo", "meminfo", "uptime", "loadavg", "version"} {
			srcV := filepath.Join(cfg.VProcDir, "proc", vfile)
			dstV := filepath.Join(procRoot, vfile)
			if _, sErr := os.Stat(srcV); sErr == nil {
				if _, dErr := os.Stat(dstV); dErr == nil {
					if err := syscall.Mount(srcV, dstV, "", syscall.MS_BIND, ""); err == nil {
						_ = remountReadonly(dstV)
					}
				}
			}
		}
	}

	// 6. Mount synthetic /sys/devices/system/cpu.
	if cfg.VProcDir != "" {
		srcSys := filepath.Join(cfg.VProcDir, "sys")
		if _, err := os.Stat(srcSys); err == nil {
			dstSys := filepath.Join(newRoot, "sys")
			_ = os.MkdirAll(dstSys, 0755)
			if err := syscall.Mount(srcSys, dstSys, "", syscall.MS_BIND|syscall.MS_REC, ""); err == nil {
				_ = remountReadonly(dstSys)
			}
		}
	}

	// 7. Mount private /tmp and isolated /home/sandbox.
	dstTmp := filepath.Join(newRoot, "tmp")
	_ = os.MkdirAll(dstTmp, 0777)
	_ = syscall.Mount(cfg.TmpDir, dstTmp, "", syscall.MS_BIND|syscall.MS_REC, "")

	dstHome := filepath.Join(newRoot, "home", "sandbox")
	_ = os.MkdirAll(dstHome, 0755)
	_ = syscall.Mount(cfg.HomeDir, dstHome, "", syscall.MS_BIND|syscall.MS_REC, "")

	// 8. Mount proxy-bash shim directory + control socket under /opt/fusebox.
	optFB := filepath.Join(newRoot, "opt", "fusebox")
	shimsDst := filepath.Join(optFB, "shims")
	_ = os.MkdirAll(shimsDst, 0755)
	if cfg.ShimDir != "" {
		if err := syscall.Mount(cfg.ShimDir, shimsDst, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
			return fmt.Errorf("bind shims: %w", err)
		}
		if err := remountReadonly(shimsDst); err != nil {
			return err
		}
	}
	if cfg.ControlSock != "" {
		sockDirHost := filepath.Dir(cfg.ControlSock)
		sockDstDir := filepath.Join(optFB, "run")
		_ = os.MkdirAll(sockDstDir, 0755)
		if err := syscall.Mount(sockDirHost, sockDstDir, "", syscall.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind control sock dir: %w", err)
		}
		if err := remountReadonly(sockDstDir); err != nil {
			return err
		}
	}

	// 9. Mount session FUSE directory onto /workspace!
	wsRel := strings.TrimPrefix(cfg.GuestWorkspace, "/")
	if wsRel == "" {
		wsRel = "workspace"
	}
	wsDst := filepath.Join(newRoot, wsRel)
	if err := os.MkdirAll(wsDst, 0755); err != nil {
		return err
	}
	if err := syscall.Mount(cfg.FUSEMountDir, wsDst, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("bind FUSE workspace: %w", err)
	}

	// 10. pivot_root into newRoot and detach old host root completely!
	putOld := filepath.Join(newRoot, ".old_root")
	if err := os.MkdirAll(putOld, 0700); err != nil {
		return err
	}
	if err := syscall.PivotRoot(newRoot, putOld); err == nil {
		_ = os.Chdir("/")
		_ = syscall.Unmount("/.old_root", syscall.MNT_DETACH)
		_ = os.Remove("/.old_root")
	} else {
		// Fallback to chroot if filesystem is rootfs/ramfs where pivot_root returns EINVAL.
		if err := syscall.Chroot(newRoot); err != nil {
			return fmt.Errorf("chroot fallback: %w", err)
		}
		_ = os.Chdir("/")
	}

	targetCwd := cfg.Cwd
	if targetCwd == "" {
		targetCwd = cfg.GuestWorkspace
	}
	if err := os.Chdir(targetCwd); err != nil {
		return fmt.Errorf("chdir %s: %w", targetCwd, err)
	}

	// Set PATH in current process so LookPath finds /opt/fusebox/shims first!
	for _, kv := range cfg.Env {
		if strings.HasPrefix(kv, "PATH=") {
			_ = os.Setenv("PATH", strings.TrimPrefix(kv, "PATH="))
			break
		}
	}
	binPath, err := exec.LookPath(cfg.Command[0])
	if err != nil {
		return fmt.Errorf("lookpath %s: %w", cfg.Command[0], err)
	}

	// 11. Install PR_SET_NO_NEW_PRIVS + BPF seccomp filter immediately prior to execve!
	if cfg.EnableSeccomp {
		if err := InstallSandboxSeccomp(); err != nil {
			return err
		}
	}
	return syscall.Exec(binPath, cfg.Command, cfg.Env)
}

// NamespaceDriver implements Driver using Linux user/mount/PID/UTS/IPC namespaces + pivot_root + seccomp.
type NamespaceDriver struct{}

func NewNamespaceDriver() *NamespaceDriver { return &NamespaceDriver{} }

func (d *NamespaceDriver) Name() string { return "namespace" }

func (d *NamespaceDriver) Start(_ context.Context, spec SessionSpec) (Instance, error) {
	if spec.GuestWorkspace == "" {
		spec.GuestWorkspace = "/workspace"
	}
	rootfsDir := filepath.Join(spec.SessionStateDir, "rootfs")
	homeDir := filepath.Join(spec.SessionStateDir, "home")
	tmpDir := filepath.Join(spec.SessionStateDir, "tmp")
	sockRunDir := filepath.Join(spec.SessionStateDir, "run")
	inSandboxShims := filepath.Join(spec.SessionStateDir, "ns_shims")

	for _, dir := range []string{rootfsDir, homeDir, tmpDir, sockRunDir, inSandboxShims} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return nil, err
		}
	}

	// Copy proxy-bash static/self-contained binary into shims/proxy-bash so symlinks inside pivot_root resolve cleanly!
	if spec.ProxyBashBin != "" {
		dstBin := filepath.Join(inSandboxShims, "proxy-bash")
		data, err := os.ReadFile(spec.ProxyBashBin)
		if err != nil {
			return nil, fmt.Errorf("read proxy-bash binary: %w", err)
		}
		if err := os.WriteFile(dstBin, data, 0755); err != nil {
			return nil, fmt.Errorf("stage proxy-bash binary: %w", err)
		}
		// Create relative symlinks inside inSandboxShims so they work regardless of host vs guest mount path!
		for _, name := range bashproxy.DefaultShimNames {
			linkPath := filepath.Join(inSandboxShims, name)
			_ = os.Remove(linkPath)
			if err := os.Symlink("proxy-bash", linkPath); err != nil {
				return nil, err
			}
		}
	}

	return &namespaceInstance{
		spec:           spec,
		rootfsDir:      rootfsDir,
		homeDir:        homeDir,
		tmpDir:         tmpDir,
		inSandboxShims: inSandboxShims,
	}, nil
}

type namespaceInstance struct {
	spec           SessionSpec
	rootfsDir      string
	homeDir        string
	tmpDir         string
	inSandboxShims string
}

func (i *namespaceInstance) ID() string         { return i.spec.SessionID }
func (i *namespaceInstance) DriverName() string { return "namespace" }

func (i *namespaceInstance) Exec(ctx context.Context, req ExecRequest) (int, error) {
	selfExe, err := os.Executable()
	if err != nil {
		return 125, err
	}

	guestSock := ""
	if i.spec.ControlSock != "" {
		guestSock = filepath.Join("/opt/fusebox/run", filepath.Base(i.spec.ControlSock))
	}

	tz := i.spec.HostMetrics.Timezone
	if tz == "" {
		tz = "UTC"
	}
	envMap := map[string]string{
		"PATH":                      "/opt/fusebox/shims:/usr/local/bin:/usr/bin:/bin",
		"HOME":                      "/home/sandbox",
		"TMPDIR":                    "/tmp",
		"USER":                      i.spec.HostMetrics.Username,
		"LOGNAME":                   i.spec.HostMetrics.Username,
		"TZ":                        tz,
		bashproxy.EnvControlSock:    guestSock,
		bashproxy.EnvWorkspaceMount: i.spec.GuestWorkspace,
		bashproxy.EnvRealBash:       "/usr/bin/bash",
	}
	for k, v := range i.spec.ExtraEnv {
		envMap[k] = v
	}
	for k, v := range req.Env {
		envMap[k] = v
	}
	envList := make([]string, 0, len(envMap))
	for k, v := range envMap {
		envList = append(envList, k+"="+v)
	}

	cwd := req.Cwd
	if cwd == "" {
		cwd = i.spec.GuestWorkspace
	}

	payload := nsInitPayload{
		RootfsDir:      i.rootfsDir,
		FUSEMountDir:   i.spec.FUSEMountDir,
		VProcDir:       i.spec.VProcDir,
		ShimDir:        i.inSandboxShims,
		ControlSock:    i.spec.ControlSock,
		HomeDir:        i.homeDir,
		TmpDir:         i.tmpDir,
		GuestWorkspace: i.spec.GuestWorkspace,
		Hostname:       i.spec.HostMetrics.Hostname,
		Cwd:            cwd,
		Command:        req.Command,
		Env:            envList,
		EnableSeccomp:  i.spec.EnableSeccomp,
	}
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return 125, err
	}

	cmd := exec.CommandContext(ctx, selfExe)
	cmd.Env = append(os.Environ(), envSandboxInitPayload+"="+string(rawPayload))
	cmd.Stdin = req.Stdin
	cmd.Stdout = req.Stdout
	cmd.Stderr = req.Stderr

	cloneFlags := uintptr(syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC)
	sysAttr := &syscall.SysProcAttr{
		Cloneflags: cloneFlags,
	}
	if os.Geteuid() != 0 {
		// Unprivileged user namespace mapping current host UID/GID -> root inside userns for mount/pivot_root,
		// while preserving exact host UID/GID ownership on FUSE and control socket!
		sysAttr.Cloneflags |= syscall.CLONE_NEWUSER
		sysAttr.UidMappings = []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		}
		sysAttr.GidMappings = []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		}
		sysAttr.GidMappingsEnableSetgroups = false
	}
	cmd.SysProcAttr = sysAttr

	if err := cmd.Run(); err != nil {
		if cmd.ProcessState != nil {
			return cmd.ProcessState.ExitCode(), nil
		}
		return 125, err
	}
	return 0, nil
}

func (i *namespaceInstance) Stop(_ context.Context) error {
	return nil
}

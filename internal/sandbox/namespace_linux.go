//go:build linux

package sandbox

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/devlink123/fuse-box/internal/bashproxy"
	"github.com/google/uuid"
)

const (
	envSandboxInitPayload = "FUSEBOX_INTERNAL_NS_INIT"
	envSandboxDaemonSock  = "FUSEBOX_INTERNAL_NS_DAEMON_SOCK"
	nsWireMagic           = "FBN1"
)

type nsInitPayload struct {
	RootfsDir      string      `json:"rootfs_dir"`
	FUSEMountDir   string      `json:"fuse_mount_dir"`
	VProcDir       string      `json:"vproc_dir"`
	ShimDir        string      `json:"shim_dir"`
	ControlSock    string      `json:"control_sock"`
	HomeDir        string      `json:"home_dir"`
	TmpDir         string      `json:"tmp_dir"`
	GuestWorkspace string      `json:"guest_workspace"`
	Hostname       string      `json:"hostname"`
	Cwd            string      `json:"cwd"`
	Command        []string    `json:"command"`
	Env            []string    `json:"env"`
	EnableSeccomp  bool        `json:"enable_seccomp"`
	ExtraBinds     []BindMount `json:"extra_binds,omitempty"`
}

type nsDaemonRequest struct {
	Op         string        `json:"op"` // "exec" or "listen_tcp"
	ListenAddr string        `json:"listen_addr,omitempty"`
	Init       nsInitPayload `json:"init,omitempty"`
}

type nsDaemonResponse struct {
	OK        bool   `json:"ok"`
	BoundAddr string `json:"bound_addr,omitempty"`
	ExitCode  int    `json:"exit_code,omitempty"`
	Error     string `json:"error,omitempty"`
}

// RunSandboxInitIfRequested intercepts internal namespace-daemon and namespace-init re-exec entrypoints.
// Call this at the top of main() in binaries/tests that spawn NamespaceDriver.
func RunSandboxInitIfRequested() {
	if daemonSock := os.Getenv(envSandboxDaemonSock); daemonSock != "" {
		_ = os.Unsetenv(envSandboxDaemonSock)
		if err := runNamespaceDaemon(daemonSock); err != nil {
			fmt.Fprintf(os.Stderr, "fusebox-ns-daemon: %v\n", err)
			os.Exit(125)
		}
		os.Exit(0)
	}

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

type ifreqFlags struct {
	Name  [syscall.IFNAMSIZ]byte
	Flags uint16
	Pad   [22]byte
}

// bringLoopbackUp activates `lo` (127.0.0.1/8 and ::1/128) inside the isolated CLONE_NEWNET namespace
// via netdevice ioctl without relying on external iproute2/ifconfig binaries.
func bringLoopbackUp() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socket(AF_INET): %w", err)
	}
	defer syscall.Close(fd)

	var ifr ifreqFlags
	copy(ifr.Name[:], "lo")
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.SIOCGIFFLAGS), uintptr(unsafe.Pointer(&ifr))); errno != 0 {
		return fmt.Errorf("ioctl(SIOCGIFFLAGS, lo): %w", errno)
	}
	ifr.Flags |= uint16(syscall.IFF_UP | syscall.IFF_RUNNING)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.SIOCSIFFLAGS), uintptr(unsafe.Pointer(&ifr))); errno != 0 {
		return fmt.Errorf("ioctl(SIOCSIFFLAGS, lo): %w", errno)
	}
	return nil
}

func runNamespaceDaemon(sockPath string) error {
	syscall.CloseOnExec(3)
	syscall.CloseOnExec(4)
	lifelineR := os.NewFile(3, "nsd-lifeline")
	readyW := os.NewFile(4, "nsd-ready")

	reportStartupErr := func(err error) error {
		if readyW != nil {
			_, _ = fmt.Fprintf(readyW, "ERR:%v\n", err)
			_ = readyW.Close()
		}
		return err
	}

	if err := bringLoopbackUp(); err != nil {
		return reportStartupErr(err)
	}

	_ = os.Remove(sockPath)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return reportStartupErr(fmt.Errorf("listen %s: %w", sockPath, err))
	}
	_ = os.Chmod(sockPath, 0600)

	_, _ = io.WriteString(readyW, "READY\n")
	_ = readyW.Close()
	readyW = nil

	go func() {
		var buf [1]byte
		_, _ = lifelineR.Read(buf[:])
		_ = ln.Close()
		_ = os.Remove(sockPath)
		os.Exit(0)
	}()

	selfExe, err := os.Executable()
	if err != nil {
		return err
	}

	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			return nil
		}
		go handleNamespaceDaemonConn(conn, selfExe)
	}
}

func handleNamespaceDaemonConn(conn *net.UnixConn, selfExe string) {
	defer conn.Close()

	rawReq, fds, err := recvUnixMsgWithFDs(conn, 3)
	if err != nil {
		return
	}
	closeAllFDs := func(list []int) {
		for _, fd := range list {
			_ = syscall.Close(fd)
		}
	}

	var req nsDaemonRequest
	if err := json.Unmarshal(rawReq, &req); err != nil {
		closeAllFDs(fds)
		_ = sendDaemonResp(conn, nsDaemonResponse{Error: err.Error()}, nil)
		return
	}

	switch req.Op {
	case "listen_tcp":
		closeAllFDs(fds)
		tcpLn, err := net.Listen("tcp", req.ListenAddr)
		if err != nil {
			_ = sendDaemonResp(conn, nsDaemonResponse{Error: err.Error()}, nil)
			return
		}
		uln, ok := tcpLn.(*net.TCPListener)
		if !ok {
			_ = tcpLn.Close()
			_ = sendDaemonResp(conn, nsDaemonResponse{Error: "unexpected non-TCP listener"}, nil)
			return
		}
		f, err := uln.File()
		boundAddr := uln.Addr().String()
		_ = tcpLn.Close()
		if err != nil {
			_ = sendDaemonResp(conn, nsDaemonResponse{Error: err.Error()}, nil)
			return
		}
		syscall.CloseOnExec(int(f.Fd()))
		_ = sendDaemonResp(conn, nsDaemonResponse{OK: true, BoundAddr: boundAddr}, []int{int(f.Fd())})
		_ = f.Close()

	case "exec":
		if len(fds) != 3 {
			closeAllFDs(fds)
			_ = sendDaemonResp(conn, nsDaemonResponse{ExitCode: 125, Error: fmt.Sprintf("expected 3 stdio FDs, got %d", len(fds))}, nil)
			return
		}
		stdinF := os.NewFile(uintptr(fds[0]), "sandbox-stdin")
		stdoutF := os.NewFile(uintptr(fds[1]), "sandbox-stdout")
		stderrF := os.NewFile(uintptr(fds[2]), "sandbox-stderr")
		closeStdio := func() {
			_ = stdinF.Close()
			_ = stdoutF.Close()
			_ = stderrF.Close()
		}

		rawInit, err := json.Marshal(req.Init)
		if err != nil {
			closeStdio()
			_ = sendDaemonResp(conn, nsDaemonResponse{ExitCode: 125, Error: err.Error()}, nil)
			return
		}

		cmdCtx, cancelCmd := context.WithCancel(context.Background())
		defer cancelCmd()

		cmd := exec.CommandContext(cmdCtx, selfExe)
		cmd.Env = append(os.Environ(), envSandboxInitPayload+"="+string(rawInit))
		cmd.Stdin = stdinF
		cmd.Stdout = stdoutF
		cmd.Stderr = stderrF
		// Child inherits this daemon's isolated CLONE_NEWUSER + CLONE_NEWNET, and gets fresh
		// mount, PID, UTS, IPC, and cgroup namespaces per Exec.
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags: syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWUTS | syscall.CLONE_NEWIPC | syscall.CLONE_NEWCGROUP,
		}

		if err := cmd.Start(); err != nil {
			closeStdio()
			_ = sendDaemonResp(conn, nsDaemonResponse{ExitCode: 125, Error: err.Error()}, nil)
			return
		}
		// Release daemon copies immediately so child exit closes stdout/stderr pipes cleanly.
		closeStdio()

		doneCh := make(chan struct{})
		go func() {
			var b [1]byte
			_, _ = conn.Read(b[:])
			select {
			case <-doneCh:
			default:
				cancelCmd()
			}
		}()

		waitErr := cmd.Wait()
		close(doneCh)

		exitCode := 0
		errStr := ""
		if waitErr != nil {
			if cmd.ProcessState != nil {
				exitCode = cmd.ProcessState.ExitCode()
			} else {
				exitCode = 125
				errStr = waitErr.Error()
			}
		}
		_ = sendDaemonResp(conn, nsDaemonResponse{OK: errStr == "", ExitCode: exitCode, Error: errStr}, nil)

	default:
		closeAllFDs(fds)
		_ = sendDaemonResp(conn, nsDaemonResponse{Error: "unknown op " + req.Op}, nil)
	}
}

func sendDaemonResp(conn *net.UnixConn, resp nsDaemonResponse, fds []int) error {
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	return sendUnixMsgWithFDs(conn, raw, fds)
}

func sendUnixMsgWithFDs(conn *net.UnixConn, payload []byte, fds []int) error {
	var hdr [8]byte
	copy(hdr[:4], nsWireMagic)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))

	var oob []byte
	if len(fds) > 0 {
		oob = syscall.UnixRights(fds...)
	}
	n, oobn, err := conn.WriteMsgUnix(hdr[:], oob, nil)
	if err != nil {
		return err
	}
	if oobn != len(oob) {
		return io.ErrShortWrite
	}
	if n < len(hdr) {
		if _, err := conn.Write(hdr[n:]); err != nil {
			return err
		}
	}
	if len(payload) > 0 {
		if _, err := conn.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func recvUnixMsgWithFDs(conn *net.UnixConn, maxFDs int) ([]byte, []int, error) {
	var hdr [8]byte
	var oob []byte
	if maxFDs > 0 {
		oob = make([]byte, syscall.CmsgSpace(maxFDs*4))
	}
	n, oobn, _, _, err := conn.ReadMsgUnix(hdr[:], oob)
	if err != nil {
		return nil, nil, err
	}

	var receivedFDs []int
	if oobn > 0 {
		scm, pErr := syscall.ParseSocketControlMessage(oob[:oobn])
		if pErr != nil {
			return nil, nil, pErr
		}
		for _, m := range scm {
			fds, uErr := syscall.ParseUnixRights(&m)
			if uErr != nil {
				for _, fd := range receivedFDs {
					_ = syscall.Close(fd)
				}
				return nil, nil, uErr
			}
			for _, fd := range fds {
				syscall.CloseOnExec(fd)
				receivedFDs = append(receivedFDs, fd)
			}
		}
	}

	cleanupOnErr := func(e error) ([]byte, []int, error) {
		for _, fd := range receivedFDs {
			_ = syscall.Close(fd)
		}
		return nil, nil, e
	}

	if n < len(hdr) {
		if _, err := io.ReadFull(conn, hdr[n:]); err != nil {
			return cleanupOnErr(err)
		}
	}
	if string(hdr[:4]) != nsWireMagic {
		return cleanupOnErr(fmt.Errorf("invalid namespace IPC header"))
	}
	length := binary.BigEndian.Uint32(hdr[4:8])
	if length > 16*1024*1024 {
		return cleanupOnErr(fmt.Errorf("namespace IPC payload too large (%d bytes)", length))
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(conn, payload); err != nil {
			return cleanupOnErr(err)
		}
	}
	return payload, receivedFDs, nil
}

// remountReadonly remounts an existing bind mount read-only. The error is fatal:
// a writable host /usr or /etc inside the sandbox would let the guest tamper with
// any host files the mapped UID can write.
func remountReadonly(dst string) error {
	flags := uintptr(syscall.MS_BIND | syscall.MS_REMOUNT | syscall.MS_RDONLY | syscall.MS_REC)
	if err := syscall.Mount("", dst, "", flags, ""); err != nil {
		return annotateRemountErr(dst, err)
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

	// 9b. Optional caller-supplied extra bind mounts (e.g., Node/Claude toolchains in namespace driver).
	for _, b := range cfg.ExtraBinds {
		cleanedGuest := filepath.Clean(b.Guest)
		if cleanedGuest == "/" || !strings.HasPrefix(cleanedGuest, "/") {
			return fmt.Errorf("invalid extra bind guest path %q", b.Guest)
		}
		dst := filepath.Join(newRoot, strings.TrimPrefix(cleanedGuest, "/"))
		relCheck, relErr := filepath.Rel(newRoot, dst)
		if relErr != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
			return fmt.Errorf("extra bind escapes rootfs: %q", b.Guest)
		}
		info, sErr := os.Stat(b.Host)
		if sErr != nil {
			return fmt.Errorf("stat extra bind %q: %w", b.Host, sErr)
		}
		if info.IsDir() {
			if err := os.MkdirAll(dst, 0755); err != nil {
				return fmt.Errorf("mkdir extra bind %q: %w", dst, err)
			}
		} else {
			if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
				return fmt.Errorf("mkdir parent extra bind %q: %w", dst, err)
			}
			f, fErr := os.OpenFile(dst, os.O_CREATE|os.O_RDONLY, 0644)
			if fErr != nil {
				return fmt.Errorf("touch extra bind %q: %w", dst, fErr)
			}
			_ = f.Close()
		}
		if err := syscall.Mount(b.Host, dst, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
			return fmt.Errorf("bind extra mount %s -> %s: %w", b.Host, b.Guest, err)
		}
		if b.ReadOnly {
			if err := remountReadonly(dst); err != nil {
				return fmt.Errorf("remount readonly %s: %w", b.Guest, err)
			}
		}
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

// NamespaceDriver implements Driver using Linux user/net/cgroup/mount/PID/UTS/IPC namespaces + pivot_root + seccomp.
type NamespaceDriver struct{}

func NewNamespaceDriver() *NamespaceDriver { return &NamespaceDriver{} }

func (d *NamespaceDriver) Name() string { return "namespace" }

func (d *NamespaceDriver) Start(ctx context.Context, spec SessionSpec) (Instance, error) {
	if err := CheckRootlessNamespacePreflight(); err != nil {
		return nil, err
	}
	if spec.GuestWorkspace == "" {
		spec.GuestWorkspace = "/workspace"
	}
	rootfsDir := filepath.Join(spec.SessionStateDir, "rootfs")
	homeDir := filepath.Join(spec.SessionStateDir, "home")
	tmpDir := filepath.Join(spec.SessionStateDir, "tmp")
	sockRunDir := filepath.Join(spec.SessionStateDir, "run")
	inSandboxShims := filepath.Join(spec.SessionStateDir, "ns_shims")
	daemonDir := filepath.Join(spec.SessionStateDir, "nsd")

	for _, dir := range []string{rootfsDir, homeDir, tmpDir, sockRunDir, inSandboxShims} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(daemonDir, 0700); err != nil {
		return nil, err
	}

	var shortDaemonDir string
	daemonSock := filepath.Join(daemonDir, "nsd.sock")
	if len(daemonSock) > 90 {
		shortDaemonDir = filepath.Join("/tmp", "fbx-nsd-"+uuid.NewString()[:8])
		if err := os.MkdirAll(shortDaemonDir, 0700); err != nil {
			return nil, err
		}
		daemonSock = filepath.Join(shortDaemonDir, "nsd.sock")
	}
	cleanupShort := func() {
		if shortDaemonDir != "" {
			_ = os.RemoveAll(shortDaemonDir)
		}
	}

	// Copy proxy-bash static/self-contained binary into shims/proxy-bash so symlinks inside pivot_root resolve cleanly!
	if spec.ProxyBashBin != "" {
		dstBin := filepath.Join(inSandboxShims, "proxy-bash")
		data, err := os.ReadFile(spec.ProxyBashBin)
		if err != nil {
			cleanupShort()
			return nil, fmt.Errorf("read proxy-bash binary: %w", err)
		}
		if err := os.WriteFile(dstBin, data, 0755); err != nil {
			cleanupShort()
			return nil, fmt.Errorf("stage proxy-bash binary: %w", err)
		}
		for _, name := range bashproxy.DefaultShimNames {
			linkPath := filepath.Join(inSandboxShims, name)
			_ = os.Remove(linkPath)
			if err := os.Symlink("proxy-bash", linkPath); err != nil {
				cleanupShort()
				return nil, err
			}
		}
	}

	selfExe, err := os.Executable()
	if err != nil {
		cleanupShort()
		return nil, err
	}

	lifelineR, lifelineW, err := os.Pipe()
	if err != nil {
		cleanupShort()
		return nil, err
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		_ = lifelineR.Close()
		_ = lifelineW.Close()
		cleanupShort()
		return nil, err
	}

	daemonCmd := exec.Command(selfExe)
	daemonCmd.Env = append(os.Environ(), envSandboxDaemonSock+"="+daemonSock)
	daemonCmd.ExtraFiles = []*os.File{lifelineR, readyW} // FD 3 and FD 4 in child
	daemonCmd.Stderr = os.Stderr

	cloneFlags := uintptr(syscall.CLONE_NEWNET | syscall.CLONE_NEWCGROUP)
	sysAttr := &syscall.SysProcAttr{
		Cloneflags: cloneFlags,
	}
	if os.Geteuid() != 0 {
		// Unprivileged user namespace mapping current host UID/GID -> root inside userns for netns/mount/pivot_root,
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
	daemonCmd.SysProcAttr = sysAttr

	if err := daemonCmd.Start(); err != nil {
		_ = lifelineR.Close()
		_ = lifelineW.Close()
		_ = readyR.Close()
		_ = readyW.Close()
		cleanupShort()
		return nil, fmt.Errorf("start sandbox namespace daemon: %w", err)
	}
	_ = lifelineR.Close()
	_ = readyW.Close()

	type readyResult struct {
		msg string
		err error
	}
	readyCh := make(chan readyResult, 1)
	go func() {
		b, rErr := io.ReadAll(readyR)
		_ = readyR.Close()
		readyCh <- readyResult{msg: strings.TrimSpace(string(b)), err: rErr}
	}()

	select {
	case <-ctx.Done():
		_ = lifelineW.Close()
		_ = daemonCmd.Process.Kill()
		_ = daemonCmd.Wait()
		cleanupShort()
		return nil, ctx.Err()
	case res := <-readyCh:
		if res.err != nil || res.msg != "READY" {
			_ = lifelineW.Close()
			_ = daemonCmd.Process.Kill()
			_ = daemonCmd.Wait()
			cleanupShort()
			return nil, fmt.Errorf("sandbox namespace daemon failed to initialize: %s (%v)", res.msg, res.err)
		}
	}

	cgroupDir, _, _ := applyDelegatedCgroupV2Limits(spec.SessionID, daemonCmd.Process.Pid, spec.Limits)

	return &namespaceInstance{
		spec:           spec,
		rootfsDir:      rootfsDir,
		homeDir:        homeDir,
		tmpDir:         tmpDir,
		inSandboxShims: inSandboxShims,
		daemonSock:     daemonSock,
		shortDaemonDir: shortDaemonDir,
		cgroupDir:      cgroupDir,
		lifelineW:      lifelineW,
		daemonCmd:      daemonCmd,
	}, nil
}

type namespaceInstance struct {
	spec           SessionSpec
	rootfsDir      string
	homeDir        string
	tmpDir         string
	inSandboxShims string
	daemonSock     string
	shortDaemonDir string
	cgroupDir      string
	lifelineW      *os.File
	daemonCmd      *exec.Cmd
	stopOnce       sync.Once
}

func (i *namespaceInstance) ID() string         { return i.spec.SessionID }
func (i *namespaceInstance) DriverName() string { return "namespace" }

// ListenTCP binds a TCP listener inside the sandbox's isolated CLONE_NEWNET network namespace
// and returns a host-usable net.Listener via SCM_RIGHTS file-descriptor passing.
func (i *namespaceInstance) ListenTCP(listenAddr string) (net.Listener, error) {
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: i.daemonSock, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("dial sandbox namespace daemon: %w", err)
	}
	defer conn.Close()

	rawReq, err := json.Marshal(nsDaemonRequest{
		Op:         "listen_tcp",
		ListenAddr: listenAddr,
	})
	if err != nil {
		return nil, err
	}
	if err := sendUnixMsgWithFDs(conn, rawReq, nil); err != nil {
		return nil, err
	}

	rawResp, fds, err := recvUnixMsgWithFDs(conn, 1)
	if err != nil {
		return nil, err
	}
	closeAll := func() {
		for _, fd := range fds {
			_ = syscall.Close(fd)
		}
	}

	var resp nsDaemonResponse
	if err := json.Unmarshal(rawResp, &resp); err != nil {
		closeAll()
		return nil, err
	}
	if !resp.OK || len(fds) != 1 {
		closeAll()
		if resp.Error != "" {
			return nil, fmt.Errorf("%s", resp.Error)
		}
		return nil, fmt.Errorf("sandbox listen_tcp returned %d FDs", len(fds))
	}

	f := os.NewFile(uintptr(fds[0]), "sandbox-tcp-listener")
	ln, err := net.FileListener(f)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	return ln, nil
}

func (i *namespaceInstance) Exec(ctx context.Context, req ExecRequest) (int, error) {
	guestSock := ""
	if i.spec.ControlSock != "" {
		guestSock = filepath.Join("/opt/fusebox/run", filepath.Base(i.spec.ControlSock))
	}

	tz := i.spec.HostMetrics.Timezone
	if tz == "" {
		tz = "UTC"
	}
	guestPath := "/opt/fusebox/shims:/home/sandbox/.local/bin"
	for _, p := range i.spec.ExtraPathDirs {
		if p != "" {
			guestPath += ":" + p
		}
	}
	guestPath += ":/usr/local/bin:/usr/bin:/bin"

	envMap := map[string]string{
		"PATH":                      guestPath,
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

	rawReq, err := json.Marshal(nsDaemonRequest{
		Op: "exec",
		Init: nsInitPayload{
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
			ExtraBinds:     i.spec.ExtraBinds,
		},
	})
	if err != nil {
		return 125, err
	}

	var stdinR, stdinW *os.File
	if req.Stdin != nil {
		stdinR, stdinW, err = os.Pipe()
		if err != nil {
			return 125, err
		}
	} else {
		stdinR, err = os.Open("/dev/null")
		if err != nil {
			return 125, err
		}
	}

	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		if stdinW != nil {
			_ = stdinW.Close()
		}
		return 125, err
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdinR.Close()
		if stdinW != nil {
			_ = stdinW.Close()
		}
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return 125, err
	}

	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: i.daemonSock, Net: "unix"})
	if err != nil {
		_ = stdinR.Close()
		if stdinW != nil {
			_ = stdinW.Close()
		}
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		return 125, fmt.Errorf("dial sandbox namespace daemon: %w", err)
	}
	defer conn.Close()

	sendErr := sendUnixMsgWithFDs(conn, rawReq, []int{int(stdinR.Fd()), int(stdoutW.Fd()), int(stderrW.Fd())})
	_ = stdinR.Close()
	_ = stdoutW.Close()
	_ = stderrW.Close()
	if sendErr != nil {
		if stdinW != nil {
			_ = stdinW.Close()
		}
		_ = stdoutR.Close()
		_ = stderrR.Close()
		return 125, sendErr
	}

	if stdinW != nil {
		go func() {
			_, _ = io.Copy(stdinW, req.Stdin)
			_ = stdinW.Close()
		}()
	}

	var copyWG sync.WaitGroup
	copyWG.Add(2)
	go func() {
		defer copyWG.Done()
		if req.Stdout != nil {
			_, _ = io.Copy(req.Stdout, stdoutR)
		} else {
			_, _ = io.Copy(io.Discard, stdoutR)
		}
		_ = stdoutR.Close()
	}()
	go func() {
		defer copyWG.Done()
		if req.Stderr != nil {
			_, _ = io.Copy(req.Stderr, stderrR)
		} else {
			_, _ = io.Copy(io.Discard, stderrR)
		}
		_ = stderrR.Close()
	}()

	execDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-execDone:
		}
	}()

	rawResp, fds, recvErr := recvUnixMsgWithFDs(conn, 0)
	close(execDone)
	for _, fd := range fds {
		_ = syscall.Close(fd)
	}
	copyWG.Wait()

	if recvErr != nil {
		if ctx.Err() != nil {
			return 125, ctx.Err()
		}
		return 125, recvErr
	}

	var resp nsDaemonResponse
	if err := json.Unmarshal(rawResp, &resp); err != nil {
		return 125, err
	}
	if resp.Error != "" && !resp.OK {
		return resp.ExitCode, fmt.Errorf("%s", resp.Error)
	}
	return resp.ExitCode, nil
}

func (i *namespaceInstance) Stop(ctx context.Context) error {
	i.stopOnce.Do(func() {
		if i.lifelineW != nil {
			_ = i.lifelineW.Close()
		}
		if i.daemonCmd != nil && i.daemonCmd.Process != nil {
			waitDone := make(chan struct{})
			go func() {
				_ = i.daemonCmd.Wait()
				close(waitDone)
			}()
			select {
			case <-waitDone:
			case <-ctx.Done():
				_ = i.daemonCmd.Process.Kill()
				<-waitDone
			}
		}
		_ = os.Remove(i.daemonSock)
		if i.shortDaemonDir != "" {
			_ = os.RemoveAll(i.shortDaemonDir)
		}
		if i.cgroupDir != "" {
			_ = os.Remove(i.cgroupDir)
		}
	})
	return nil
}

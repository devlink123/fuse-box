package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	fcJailKernelName   = "vmlinux"
	fcJailRootfsName   = "rootfs.ext4"
	fcJailScratchName  = "scratch.ext4"
	fcJailConfigName   = "firecracker-config.json"
	fcJailAPISockName  = "firecracker.sock"
	fcJailVsockName    = "fc.vsock"
	fcJailVirtiofsName = "virtiofs.sock"
	fcGuestExecPort    = 5000
	fcScratchSizeMB    = 256
)

// FCNetworkInterface matches Firecracker's network-interfaces entry schema.
// Fuse-box intentionally leaves NetworkInterfaces empty to enforce zero guest NICs.
type FCNetworkInterface struct {
	IfaceID     string `json:"iface_id"`
	HostDevName string `json:"host_dev_name"`
	GuestMAC    string `json:"guest_mac,omitempty"`
}

// FirecrackerVMConfig matches Firecracker's JSON configuration schema.
type FirecrackerVMConfig struct {
	BootSource        FCBootSource         `json:"boot-source"`
	Drives            []FCDrive            `json:"drives"`
	MachineConfig     FCMachineConfig      `json:"machine-config"`
	NetworkInterfaces []FCNetworkInterface `json:"network-interfaces,omitempty"`
	Vsock             *FCVsock             `json:"vsock,omitempty"`
}

type FCBootSource struct {
	KernelImagePath string `json:"kernel_image_path"`
	BootArgs        string `json:"boot_args"`
}

type FCDrive struct {
	DriveID      string `json:"drive_id"`
	PathOnHost   string `json:"path_on_host"`
	IsRootDevice bool   `json:"is_root_device"`
	IsReadOnly   bool   `json:"is_read_only"`
}

type FCMachineConfig struct {
	VcpuCount  int  `json:"vcpu_count"`
	MemSizeMib int  `json:"mem_size_mib"`
	Smt        bool `json:"smt"`
}

type FCVsock struct {
	GuestCID uint32 `json:"guest_cid"`
	UdsPath  string `json:"uds_path"`
}

// FirecrackerLaunch is the jailer command used to start a per-session microVM.
// Paths in Config are jailed (seen by Firecracker after chroot). Host-visible
// sockets and the config file live under JailRoot (or ShortDir when UNIX_PATH_MAX
// requires a short host socket directory).
type FirecrackerLaunch struct {
	Bin        string
	Args       []string
	APISock    string
	VsockUDS   string
	ConfigPath string
	JailRoot   string
	ShortDir   string
	Config     FirecrackerVMConfig
	Virtiofsd  *VirtiofsdLaunch
}

type firecrackerExecRequest struct {
	Command     []string          `json:"command"`
	Cwd         string            `json:"cwd,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	StreamStdin bool              `json:"stream_stdin,omitempty"`
}

type firecrackerExecResponse struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

type fcVsockExecRequest = firecrackerExecRequest

type fcVsockFrame struct {
	Kind     string `json:"kind,omitempty"` // "stdin", "stdin_eof", "stdout", "stderr", "exit", "error", or "" (single-shot)
	Data     []byte `json:"data,omitempty"`
	Stdout   string `json:"stdout,omitempty"`
	Stderr   string `json:"stderr,omitempty"`
	ExitCode int    `json:"exit_code"`
	Message  string `json:"message,omitempty"`
}

func jailUnixPath(name string) string { return "/" + name }

func sanitizeJailerID(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "fusebox-vm"
	}
	if len(out) > 64 {
		return out[:64]
	}
	return out
}

func firecrackerExecName(spec SessionSpec) string {
	fcBin := spec.FirecrackerBin
	if fcBin == "" {
		fcBin = "/usr/bin/firecracker"
	}
	return filepath.Base(fcBin)
}

// firecrackerChrootLayout selects a chroot base directory and jailer ID that keeps
// host-visible socket paths (<jailRoot>/fc.vsock and <jailRoot>/fc.vsock_5001) strictly
// below Linux UNIX_PATH_MAX (108 bytes).
func firecrackerChrootLayout(spec SessionSpec) (chrootBase, jailerID, jailRoot, shortDir string) {
	execName := firecrackerExecName(spec)
	jailerID = sanitizeJailerID(spec.SessionID)
	chrootBase = filepath.Join(spec.SessionStateDir, "jailer")
	jailRoot = filepath.Join(chrootBase, execName, jailerID, "root")

	vsockUDS := filepath.Join(jailRoot, fcJailVsockName)
	apiSock := filepath.Join(jailRoot, fcJailAPISockName)
	if len(vsockUDS) <= maxVsockUDSPathLen && len(apiSock) <= maxUnixSocketPathLen {
		return chrootBase, jailerID, jailRoot, ""
	}

	shortDir = filepath.Join(shortSocketRootDir(), "fbx-fc-"+shortPathHash(spec.SessionStateDir, spec.SessionID))
	chrootBase = shortDir
	jailRoot = filepath.Join(chrootBase, execName, jailerID, "root")
	vsockUDS = filepath.Join(jailRoot, fcJailVsockName)
	apiSock = filepath.Join(jailRoot, fcJailAPISockName)
	if (len(vsockUDS) > maxVsockUDSPathLen || len(apiSock) > maxUnixSocketPathLen) && len(jailerID) > 20 {
		jailerID = "fc-" + shortPathHash(jailerID, "id")
		jailRoot = filepath.Join(chrootBase, execName, jailerID, "root")
	}
	return chrootBase, jailerID, jailRoot, shortDir
}

func firecrackerJailRoot(spec SessionSpec) string {
	_, _, jailRoot, _ := firecrackerChrootLayout(spec)
	return jailRoot
}

func sanitizeBootArgToken(raw, fallback string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '/' {
			b.WriteByte(c)
		}
	}
	out := b.String()
	if out == "" {
		return fallback
	}
	return out
}

// BuildFirecrackerConfig generates a hardened per-session microVM specification
// (read-only rootfs + ephemeral writable scratch drive, zero guest network interfaces,
// no host credentials in boot args) and Jailer argv.
func BuildFirecrackerConfig(spec SessionSpec) (FirecrackerVMConfig, []string) {
	vcpus := int(spec.Limits.CPUs)
	if vcpus <= 0 {
		vcpus = 2
	}
	memMiB := spec.Limits.MemoryMB
	if memMiB <= 0 {
		memMiB = 512
	}
	cid := spec.VsockCID
	if cid < 3 {
		cid = 3
	}
	ws := sanitizeBootArgToken(spec.GuestWorkspace, "/workspace")
	hn := sanitizeBootArgToken(spec.HostMetrics.Hostname, "fusebox-vm")
	sid := sanitizeBootArgToken(spec.SessionID, "sess-unknown")

	// Security Invariant #1: never embed FUSEBOX_TOKEN or HostTunnelToken in boot_args.
	bootArgs := fmt.Sprintf(
		"ro console=ttyS0 reboot=k panic=1 pci=off init=/sbin/fusebox-guest-init fusebox.session=%s fusebox.workspace=%s fusebox.hostname=%s fusebox.scratch=/dev/vdb",
		sid, ws, hn,
	)
	if spec.VirtiofsdBin != "" || spec.WorkspaceHostMount != "" {
		tag := sanitizeBootArgToken(spec.VirtioFSTag, DefaultVirtioFSTag)
		bootArgs += fmt.Sprintf(" fusebox.virtiofs_tag=%s", tag)
	}

	vmCfg := FirecrackerVMConfig{
		BootSource: FCBootSource{
			KernelImagePath: jailUnixPath(fcJailKernelName),
			BootArgs:        bootArgs,
		},
		Drives: []FCDrive{
			{
				DriveID:      "rootfs",
				PathOnHost:   jailUnixPath(fcJailRootfsName),
				IsRootDevice: true,
				IsReadOnly:   true,
			},
			{
				DriveID:      "scratch",
				PathOnHost:   jailUnixPath(fcJailScratchName),
				IsRootDevice: false,
				IsReadOnly:   false,
			},
		},
		MachineConfig: FCMachineConfig{
			VcpuCount:  vcpus,
			MemSizeMib: memMiB,
			Smt:        false,
		},
		NetworkInterfaces: nil, // Explicitly zero guest network interfaces.
		Vsock: &FCVsock{
			GuestCID: cid,
			UdsPath:  jailUnixPath(fcJailVsockName),
		},
	}

	fcBin := spec.FirecrackerBin
	if fcBin == "" {
		fcBin = "/usr/bin/firecracker"
	}
	chrootBase, jailerID, _, _ := firecrackerChrootLayout(spec)
	jailerArgs := []string{
		"--id", jailerID,
		"--exec-file", fcBin,
		"--uid", fmt.Sprintf("%d", os.Getuid()),
		"--gid", fmt.Sprintf("%d", os.Getgid()),
		"--chroot-base-dir", chrootBase,
	}
	return vmCfg, jailerArgs
}

func resolveFirecrackerBins(spec SessionSpec) (SessionSpec, error) {
	var err error
	if spec.FirecrackerBin == "" {
		spec.FirecrackerBin, err = exec.LookPath("firecracker")
		if err != nil {
			return spec, fmt.Errorf("firecracker binary not found in PATH: %w", err)
		}
	}
	if spec.FirecrackerBin, err = filepath.Abs(spec.FirecrackerBin); err != nil {
		return spec, err
	}
	if spec.JailerBin == "" {
		lp, lErr := exec.LookPath("jailer")
		if lErr != nil {
			if !spec.AllowUnjailedFirecracker {
				return spec, fmt.Errorf("jailer binary not found in PATH (required to launch Firecracker): %w", lErr)
			}
			return spec, nil
		}
		spec.JailerBin = lp
	}
	if spec.JailerBin != "" {
		if spec.JailerBin, err = filepath.Abs(spec.JailerBin); err != nil {
			return spec, err
		}
	}
	return spec, nil
}

func maybeBuildVirtiofsdLaunch(spec SessionSpec, sockBaseDir string) (*VirtiofsdLaunch, error) {
	if spec.VirtiofsdBin == "" && spec.WorkspaceHostMount == "" {
		return nil, nil
	}
	sharedDir := spec.WorkspaceHostMount
	if sharedDir == "" {
		sharedDir = spec.FUSEMountDir
	}
	if sharedDir == "" {
		return nil, fmt.Errorf("virtiofsd configured without WorkspaceHostMount or FUSEMountDir")
	}
	sockPath := spec.VirtioFSSockPath
	if sockPath == "" {
		sockPath = filepath.Join(sockBaseDir, fcJailVirtiofsName)
	}
	vfsLaunch, err := BuildVirtiofsdLaunch(VirtioFSConfig{
		Bin:               spec.VirtiofsdBin,
		SharedDir:         sharedDir,
		SocketPath:        sockPath,
		Tag:               spec.VirtioFSTag,
		Sandbox:           spec.VirtioFSSandbox,
		Cache:             spec.VirtioFSCache,
		AnnounceSubmounts: true,
	})
	if err != nil {
		return nil, err
	}
	return &vfsLaunch, nil
}

// BuildFirecrackerLaunch resolves jailer/firecracker binaries and returns the full launch specification.
func BuildFirecrackerLaunch(spec SessionSpec) (FirecrackerLaunch, error) {
	if spec.KernelImagePath == "" || spec.RootfsImagePath == "" {
		return FirecrackerLaunch{}, fmt.Errorf("firecracker requires kernel_image_path and rootfs_image_path (see scripts/build-firecracker-rootfs.sh)")
	}
	resolved, err := resolveFirecrackerBins(spec)
	if err != nil {
		return FirecrackerLaunch{}, err
	}
	vmCfg, jailerArgs := BuildFirecrackerConfig(resolved)
	// Security Invariant #1: explicitly guarantee zero guest network interfaces.
	vmCfg.NetworkInterfaces = nil

	if resolved.JailerBin == "" && resolved.AllowUnjailedFirecracker {
		cfgPath := filepath.Join(resolved.SessionStateDir, fcJailConfigName)
		vsockPath, shortDir := ResolveShortVsockUDS(resolved.SessionStateDir, resolved.SessionID)
		apiSock := filepath.Join(resolved.SessionStateDir, fcJailAPISockName)
		if shortDir != "" || len(apiSock) > maxUnixSocketPathLen {
			if shortDir == "" {
				shortDir = filepath.Join(shortSocketRootDir(), "fbx-fc-"+shortPathHash(resolved.SessionStateDir, resolved.SessionID))
			}
			apiSock = filepath.Join(shortDir, "api.sock")
			if len(vsockPath) > maxVsockUDSPathLen {
				vsockPath = filepath.Join(shortDir, "v.sock")
			}
		}
		scratchPath := resolved.ScratchImagePath
		if scratchPath == "" {
			scratchPath = filepath.Join(resolved.SessionStateDir, fcJailScratchName)
		}
		vmCfg.BootSource.KernelImagePath = resolved.KernelImagePath
		vmCfg.Drives[0].PathOnHost = resolved.RootfsImagePath
		vmCfg.Drives[1].PathOnHost = scratchPath
		vmCfg.Vsock.UdsPath = vsockPath

		sockBase := filepath.Dir(vsockPath)
		vfsLaunch, err := maybeBuildVirtiofsdLaunch(resolved, sockBase)
		if err != nil {
			return FirecrackerLaunch{}, err
		}

		return FirecrackerLaunch{
			Bin:        resolved.FirecrackerBin,
			Args:       []string{"--api-sock", apiSock, "--config-file", cfgPath},
			APISock:    apiSock,
			VsockUDS:   vsockPath,
			ConfigPath: cfgPath,
			JailRoot:   resolved.SessionStateDir,
			ShortDir:   shortDir,
			Config:     vmCfg,
			Virtiofsd:  vfsLaunch,
		}, nil
	}

	_, _, jailRoot, shortDir := firecrackerChrootLayout(resolved)
	args := make([]string, 0, len(jailerArgs)+5)
	args = append(args, jailerArgs...)
	args = append(args, "--", "--api-sock", jailUnixPath(fcJailAPISockName), "--config-file", jailUnixPath(fcJailConfigName))

	vfsLaunch, err := maybeBuildVirtiofsdLaunch(resolved, jailRoot)
	if err != nil {
		return FirecrackerLaunch{}, err
	}

	return FirecrackerLaunch{
		Bin:        resolved.JailerBin,
		Args:       args,
		APISock:    filepath.Join(jailRoot, fcJailAPISockName),
		VsockUDS:   filepath.Join(jailRoot, fcJailVsockName),
		ConfigPath: filepath.Join(jailRoot, fcJailConfigName),
		JailRoot:   jailRoot,
		ShortDir:   shortDir,
		Config:     vmCfg,
		Virtiofsd:  vfsLaunch,
	}, nil
}

func stageFileIntoChroot(src, dst string) error {
	_ = os.Remove(dst)
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	st, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, st.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func createScratchImage(path string, sizeMB int) error {
	if sizeMB <= 0 {
		sizeMB = fcScratchSizeMB
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if err := f.Truncate(int64(sizeMB) << 20); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if mkfs, err := exec.LookPath("mkfs.ext4"); err == nil {
		_ = exec.Command(mkfs, "-F", "-q", path).Run()
	}
	return nil
}

func prepareFirecrackerJail(spec SessionSpec, launch FirecrackerLaunch) error {
	if err := os.MkdirAll(launch.JailRoot, 0755); err != nil {
		return err
	}
	if launch.ShortDir != "" {
		if err := os.MkdirAll(launch.ShortDir, 0700); err != nil {
			return err
		}
	}
	if launch.Virtiofsd != nil {
		if err := os.MkdirAll(filepath.Dir(launch.Virtiofsd.SocketPath), 0700); err != nil {
			return err
		}
	}
	if launch.Bin != spec.FirecrackerBin {
		if err := stageFileIntoChroot(spec.KernelImagePath, filepath.Join(launch.JailRoot, fcJailKernelName)); err != nil {
			return fmt.Errorf("place kernel in jail: %w", err)
		}
		if err := stageFileIntoChroot(spec.RootfsImagePath, filepath.Join(launch.JailRoot, fcJailRootfsName)); err != nil {
			return fmt.Errorf("place rootfs in jail: %w", err)
		}
	}
	scratchDst := filepath.Join(launch.JailRoot, fcJailScratchName)
	if spec.ScratchImagePath != "" && spec.ScratchImagePath != scratchDst {
		if err := stageFileIntoChroot(spec.ScratchImagePath, scratchDst); err != nil {
			return fmt.Errorf("place scratch in jail: %w", err)
		}
	} else if _, sErr := os.Stat(scratchDst); sErr != nil {
		if err := createScratchImage(scratchDst, fcScratchSizeMB); err != nil {
			return err
		}
	}
	cfgJSON, err := json.MarshalIndent(launch.Config, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(launch.ConfigPath, cfgJSON, 0600)
}

type FirecrackerDriver struct{}

func NewFirecrackerDriver() *FirecrackerDriver { return &FirecrackerDriver{} }

func (d *FirecrackerDriver) Name() string { return "firecracker" }

func (d *FirecrackerDriver) Start(ctx context.Context, spec SessionSpec) (Instance, error) {
	if _, err := os.Stat("/dev/kvm"); err != nil {
		return nil, fmt.Errorf("firecracker requires /dev/kvm hardware virtualization (%w); use 'namespace' or 'oci' driver on non-KVM hosts", err)
	}

	launch, err := BuildFirecrackerLaunch(spec)
	if err != nil {
		return nil, err
	}
	if err := prepareFirecrackerJail(spec, launch); err != nil {
		return nil, err
	}
	_ = os.Remove(launch.APISock)
	_ = os.Remove(launch.VsockUDS)

	inst := &firecrackerInstance{
		id:       spec.SessionID,
		apiSock:  launch.APISock,
		vsock:    launch.VsockUDS,
		shortDir: launch.ShortDir,
	}

	cleanupOnErr := func() {
		_ = inst.Close()
	}

	// Start host-side vsock bridges BEFORE launching Firecracker so guest connections to
	// CID=2:5001 (<vsock_uds>_5001) and CID=2:5002 (<vsock_uds>_5002) never race boot.
	if spec.ControlSock != "" {
		cb, cErr := StartVsockControlBridge(VsockControlBridgeConfig{
			VsockUDS:        launch.VsockUDS,
			Port:            spec.VsockControlPort,
			HostControlSock: spec.ControlSock,
		})
		if cErr != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("start firecracker vsock control bridge: %w", cErr)
		}
		inst.controlBridge = cb
	}

	if spec.HostTunnelTarget != "" {
		tb, tErr := StartVsockTunnelBridge(VsockTunnelBridgeConfig{
			VsockUDS:    launch.VsockUDS,
			Port:        spec.VsockTunnelPort,
			UpstreamURL: spec.HostTunnelTarget,
			HostToken:   spec.HostTunnelToken,
		})
		if tErr != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("start firecracker vsock tunnel bridge: %w", tErr)
		}
		inst.tunnelBridge = tb
	}

	if launch.Virtiofsd != nil {
		_ = os.Remove(launch.Virtiofsd.SocketPath)
		vfsCmd := exec.CommandContext(ctx, launch.Virtiofsd.Bin, launch.Virtiofsd.Args...)
		if vErr := vfsCmd.Start(); vErr != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("start virtiofsd: %w", vErr)
		}
		inst.virtiofsdCmd = vfsCmd
		inst.virtiofsdSock = launch.Virtiofsd.SocketPath
		vfsDeadline := time.Now().Add(5 * time.Second)
		vfsReady := false
		for time.Now().Before(vfsDeadline) {
			if _, sErr := os.Stat(launch.Virtiofsd.SocketPath); sErr == nil {
				vfsReady = true
				break
			}
			select {
			case <-ctx.Done():
				cleanupOnErr()
				return nil, ctx.Err()
			case <-time.After(20 * time.Millisecond):
			}
		}
		if !vfsReady {
			cleanupOnErr()
			return nil, fmt.Errorf("virtiofsd socket %s did not become ready within 5s", launch.Virtiofsd.SocketPath)
		}
	}

	cmd := exec.CommandContext(ctx, launch.Bin, launch.Args...)
	if err := cmd.Start(); err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("start firecracker jailer: %w", err)
	}
	inst.cmd = cmd

	deadline := time.Now().Add(10 * time.Second)
	apiReady := false
	for time.Now().Before(deadline) {
		if _, err := os.Stat(launch.APISock); err == nil {
			apiReady = true
			break
		}
		select {
		case <-ctx.Done():
			cleanupOnErr()
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	if !apiReady {
		cleanupOnErr()
		return nil, fmt.Errorf("firecracker API socket %s did not become ready within 10s", launch.APISock)
	}

	return inst, nil
}

type firecrackerInstance struct {
	id            string
	cmd           *exec.Cmd
	virtiofsdCmd  *exec.Cmd
	virtiofsdSock string
	apiSock       string
	vsock         string
	shortDir      string
	controlBridge *VsockControlBridge
	tunnelBridge  *VsockTunnelBridge
}

func (i *firecrackerInstance) ID() string         { return i.id }
func (i *firecrackerInstance) DriverName() string { return "firecracker" }

func sanitizeGuestEnv(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		// Security Invariant #1: FUSEBOX_TOKEN must never cross into the Firecracker guest.
		if strings.EqualFold(k, "FUSEBOX_TOKEN") {
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (i *firecrackerInstance) Exec(ctx context.Context, req ExecRequest) (int, error) {
	conn, br, err := dialFirecrackerVsock(ctx, i.vsock, fcGuestExecPort)
	if err != nil {
		return 125, fmt.Errorf("dial guest vsock %s: %w", i.vsock, err)
	}
	defer conn.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	execReq := firecrackerExecRequest{
		Command:     req.Command,
		Cwd:         req.Cwd,
		Env:         sanitizeGuestEnv(req.Env),
		StreamStdin: req.Stdin != nil,
	}
	payload, err := json.Marshal(execReq)
	if err != nil {
		return 125, err
	}
	if _, err := conn.Write(append(payload, '\n')); err != nil {
		return 125, err
	}

	if req.Stdin != nil {
		go func() {
			buf := make([]byte, 32*1024)
			for {
				n, rErr := req.Stdin.Read(buf)
				if n > 0 {
					chunk, mErr := json.Marshal(fcVsockFrame{Kind: "stdin", Data: buf[:n]})
					if mErr == nil {
						_, _ = conn.Write(append(chunk, '\n'))
					}
				}
				if rErr != nil {
					eofFrame, _ := json.Marshal(fcVsockFrame{Kind: "stdin_eof"})
					_, _ = conn.Write(append(eofFrame, '\n'))
					return
				}
			}
		}()
	}

	scanner := bufio.NewScanner(br)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var frame fcVsockFrame
		if err := json.Unmarshal([]byte(line), &frame); err != nil {
			return 125, fmt.Errorf("decode guest vsock frame: %w", err)
		}
		switch frame.Kind {
		case "stdout":
			if req.Stdout != nil && len(frame.Data) > 0 {
				_, _ = req.Stdout.Write(frame.Data)
			}
		case "stderr":
			if req.Stderr != nil && len(frame.Data) > 0 {
				_, _ = req.Stderr.Write(frame.Data)
			}
		case "error":
			return 125, fmt.Errorf("guest vsock exec error: %s", frame.Message)
		case "exit", "":
			if err := copyExecOutput(req.Stdout, frame.Stdout); err != nil {
				return frame.ExitCode, err
			}
			if err := copyExecOutput(req.Stderr, frame.Stderr); err != nil {
				return frame.ExitCode, err
			}
			return frame.ExitCode, nil
		}
	}
	if err := scanner.Err(); err != nil {
		if ctx.Err() != nil {
			return 125, ctx.Err()
		}
		return 125, err
	}
	return 125, io.ErrUnexpectedEOF
}

func dialFirecrackerVsock(ctx context.Context, uds string, port int) (net.Conn, *bufio.Reader, error) {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", uds)
	if err != nil {
		return nil, nil, err
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %d\n", port); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("CONNECT handshake: %w", err)
	}
	if !strings.HasPrefix(line, "OK ") {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("CONNECT %d rejected: %s", port, strings.TrimSpace(line))
	}
	return conn, br, nil
}

func copyExecOutput(w io.Writer, data string) error {
	if w == nil || data == "" {
		return nil
	}
	_, err := io.WriteString(w, data)
	return err
}

func (i *firecrackerInstance) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return i.Stop(ctx)
}

func (i *firecrackerInstance) Stop(ctx context.Context) error {
	if i.apiSock != "" {
		hc := &http.Client{
			Timeout: 1 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", i.apiSock)
				},
			},
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPut, "http://localhost/actions", bytes.NewReader([]byte(`{"action_type":"SendCtrlAltDel"}`)))
		req.Header.Set("Content-Type", "application/json")
		if resp, err := hc.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}

	if i.cmd != nil && i.cmd.Process != nil {
		_ = i.cmd.Process.Kill()
		_ = i.cmd.Wait()
		i.cmd = nil
	}
	if i.controlBridge != nil {
		_ = i.controlBridge.Close()
		i.controlBridge = nil
	}
	if i.tunnelBridge != nil {
		_ = i.tunnelBridge.Close()
		i.tunnelBridge = nil
	}
	if i.virtiofsdCmd != nil && i.virtiofsdCmd.Process != nil {
		_ = i.virtiofsdCmd.Process.Kill()
		_ = i.virtiofsdCmd.Wait()
		i.virtiofsdCmd = nil
	}
	if i.virtiofsdSock != "" {
		_ = os.Remove(i.virtiofsdSock)
	}
	if i.shortDir != "" {
		_ = os.RemoveAll(i.shortDir)
	}
	return nil
}

func handleFirecrackerGuestExec(rw io.ReadWriteCloser) {
	defer rw.Close()
	sc := bufio.NewScanner(rw)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	if !sc.Scan() {
		return
	}
	var req firecrackerExecRequest
	if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
		return
	}
	var stdinReader io.Reader
	if req.StreamStdin {
		var stdinBuf bytes.Buffer
		for sc.Scan() {
			var fr fcVsockFrame
			if json.Unmarshal(sc.Bytes(), &fr) != nil {
				break
			}
			if fr.Kind == "stdin_eof" {
				break
			}
			stdinBuf.Write(fr.Data)
		}
		stdinReader = &stdinBuf
	}
	resp := runFirecrackerGuestCommandWithStdin(req, stdinReader)
	_ = json.NewEncoder(rw).Encode(resp)
}

const fcMaxGuestOutputBytes = 4 * 1024 * 1024

type limitedGuestBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedGuestBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() < b.limit {
		remain := b.limit - b.buf.Len()
		if len(p) <= remain {
			b.buf.Write(p)
		} else {
			b.buf.Write(p[:remain])
			b.buf.WriteString("\n[fusebox: guest output truncated]\n")
			b.truncated = true
		}
	}
	return len(p), nil
}

func (b *limitedGuestBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func runFirecrackerGuestCommand(req firecrackerExecRequest) firecrackerExecResponse {
	return runFirecrackerGuestCommandWithStdin(req, nil)
}

func runFirecrackerGuestCommandWithStdin(req firecrackerExecRequest, stdin io.Reader) firecrackerExecResponse {
	if len(req.Command) == 0 {
		return firecrackerExecResponse{ExitCode: 125, Stderr: "empty command"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, req.Command[0], req.Command[1:]...)
	if req.Cwd != "" {
		cmd.Dir = req.Cwd
	}
	if len(req.Env) > 0 {
		env := os.Environ()
		for k, v := range req.Env {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
	}
	if stdin != nil {
		cmd.Stdin = stdin
	}
	stdout := &limitedGuestBuffer{limit: fcMaxGuestOutputBytes}
	stderr := &limitedGuestBuffer{limit: fcMaxGuestOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	resp := firecrackerExecResponse{Stdout: stdout.String(), Stderr: stderr.String()}
	if err == nil {
		return resp
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		resp.ExitCode = ee.ExitCode()
		return resp
	}
	resp.ExitCode = 125
	if resp.Stderr != "" {
		resp.Stderr += "\n"
	}
	resp.Stderr += err.Error()
	return resp
}

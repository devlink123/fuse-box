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
	"time"
)

const (
	fcJailKernelName  = "vmlinux"
	fcJailRootfsName  = "rootfs.ext4"
	fcJailScratchName = "scratch.ext4"
	fcJailConfigName  = "firecracker-config.json"
	fcJailAPISockName = "firecracker.sock"
	fcJailVsockName   = "fc.vsock"
	fcGuestExecPort   = 5000
	fcScratchSizeMB   = 512
)

// FirecrackerVMConfig matches Firecracker's JSON configuration schema.
type FirecrackerVMConfig struct {
	BootSource    FCBootSource    `json:"boot-source"`
	Drives        []FCDrive       `json:"drives"`
	MachineConfig FCMachineConfig `json:"machine-config"`
	Vsock         *FCVsock        `json:"vsock,omitempty"`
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
// sockets and the config file live under JailRoot.
type FirecrackerLaunch struct {
	Bin        string
	Args       []string
	APISock    string
	VsockUDS   string
	ConfigPath string
	JailRoot   string
	Config     FirecrackerVMConfig
}

type firecrackerExecRequest struct {
	Command []string          `json:"command"`
	Cwd     string            `json:"cwd"`
	Env     map[string]string `json:"env"`
}

type firecrackerExecResponse struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

func jailUnixPath(name string) string { return "/" + name }

func firecrackerExecName(spec SessionSpec) string {
	fcBin := spec.FirecrackerBin
	if fcBin == "" {
		fcBin = "/usr/bin/firecracker"
	}
	return filepath.Base(fcBin)
}

func firecrackerJailRoot(spec SessionSpec) string {
	return filepath.Join(spec.SessionStateDir, "jailer", firecrackerExecName(spec), spec.SessionID, "root")
}

// BuildFirecrackerConfig generates a hardened per-session microVM specification and Jailer argv.
// Drive and vsock paths are jail-relative because Start always launches via jailer.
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
	ws := spec.GuestWorkspace
	if ws == "" {
		ws = "/workspace"
	}
	hn := spec.HostMetrics.Hostname
	if hn == "" {
		hn = "fusebox-vm"
	}

	bootArgs := fmt.Sprintf(
		"console=ttyS0 reboot=k panic=1 pci=off init=/sbin/fusebox-guest-init fusebox.session=%s fusebox.workspace=%s fusebox.hostname=%s",
		spec.SessionID, ws, hn,
	)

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
		Vsock: &FCVsock{
			GuestCID: cid,
			UdsPath:  jailUnixPath(fcJailVsockName),
		},
	}

	fcBin := spec.FirecrackerBin
	if fcBin == "" {
		fcBin = "/usr/bin/firecracker"
	}
	jailerArgs := []string{
		"--id", spec.SessionID,
		"--exec-file", fcBin,
		"--uid", fmt.Sprintf("%d", os.Getuid()),
		"--gid", fmt.Sprintf("%d", os.Getgid()),
		"--chroot-base-dir", filepath.Join(spec.SessionStateDir, "jailer"),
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
	if spec.JailerBin == "" {
		spec.JailerBin, err = exec.LookPath("jailer")
		if err != nil {
			return spec, fmt.Errorf("jailer binary not found in PATH (required to launch Firecracker): %w", err)
		}
	}
	if spec.FirecrackerBin, err = filepath.Abs(spec.FirecrackerBin); err != nil {
		return spec, err
	}
	if spec.JailerBin, err = filepath.Abs(spec.JailerBin); err != nil {
		return spec, err
	}
	return spec, nil
}

// BuildFirecrackerLaunch resolves jailer/firecracker binaries and returns the
// full jailer argv. Callers must exec launch.Bin with launch.Args; the VMM is
// never started as a top-level firecracker process.
func BuildFirecrackerLaunch(spec SessionSpec) (FirecrackerLaunch, error) {
	if spec.KernelImagePath == "" || spec.RootfsImagePath == "" {
		return FirecrackerLaunch{}, fmt.Errorf("firecracker requires kernel_image_path and rootfs_image_path (see scripts/build-firecracker-rootfs.sh)")
	}
	resolved, err := resolveFirecrackerBins(spec)
	if err != nil {
		return FirecrackerLaunch{}, err
	}
	vmCfg, jailerArgs := BuildFirecrackerConfig(resolved)
	jailRoot := firecrackerJailRoot(resolved)
	args := make([]string, 0, len(jailerArgs)+5)
	args = append(args, jailerArgs...)
	args = append(args, "--", "--api-sock", jailUnixPath(fcJailAPISockName), "--config-file", jailUnixPath(fcJailConfigName))
	return FirecrackerLaunch{
		Bin:        resolved.JailerBin,
		Args:       args,
		APISock:    filepath.Join(jailRoot, fcJailAPISockName),
		VsockUDS:   filepath.Join(jailRoot, fcJailVsockName),
		ConfigPath: filepath.Join(jailRoot, fcJailConfigName),
		JailRoot:   jailRoot,
		Config:     vmCfg,
	}, nil
}

func placeInJail(src, dst string) error {
	_ = os.Remove(dst)
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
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
	mkfs, err := exec.LookPath("mkfs.ext4")
	if err != nil {
		return fmt.Errorf("mkfs.ext4 required to format Firecracker scratch drive: %w", err)
	}
	out, err := exec.Command(mkfs, "-F", "-q", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("mkfs.ext4 scratch: %w (%s)", err, bytes.TrimSpace(out))
	}
	return nil
}

func prepareFirecrackerJail(spec SessionSpec, launch FirecrackerLaunch) error {
	if err := os.MkdirAll(launch.JailRoot, 0755); err != nil {
		return err
	}
	if err := placeInJail(spec.KernelImagePath, filepath.Join(launch.JailRoot, fcJailKernelName)); err != nil {
		return fmt.Errorf("place kernel in jail: %w", err)
	}
	if err := placeInJail(spec.RootfsImagePath, filepath.Join(launch.JailRoot, fcJailRootfsName)); err != nil {
		return fmt.Errorf("place rootfs in jail: %w", err)
	}
	if err := createScratchImage(filepath.Join(launch.JailRoot, fcJailScratchName), fcScratchSizeMB); err != nil {
		return err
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

	cmd := exec.CommandContext(ctx, launch.Bin, launch.Args...)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start firecracker jailer: %w", err)
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(launch.APISock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	return &firecrackerInstance{
		id:      spec.SessionID,
		cmd:     cmd,
		apiSock: launch.APISock,
		vsock:   launch.VsockUDS,
	}, nil
}

type firecrackerInstance struct {
	id      string
	cmd     *exec.Cmd
	apiSock string
	vsock   string
}

func (i *firecrackerInstance) ID() string         { return i.id }
func (i *firecrackerInstance) DriverName() string { return "firecracker" }

func (i *firecrackerInstance) Exec(ctx context.Context, req ExecRequest) (int, error) {
	conn, br, err := dialFirecrackerVsock(ctx, i.vsock, fcGuestExecPort)
	if err != nil {
		return 125, fmt.Errorf("dial guest vsock %s: %w", i.vsock, err)
	}
	defer conn.Close()

	if err := json.NewEncoder(conn).Encode(firecrackerExecRequest{
		Command: req.Command,
		Cwd:     req.Cwd,
		Env:     req.Env,
	}); err != nil {
		return 125, err
	}
	var resp firecrackerExecResponse
	if err := json.NewDecoder(br).Decode(&resp); err != nil {
		return 125, err
	}
	if err := copyExecOutput(req.Stdout, resp.Stdout); err != nil {
		return resp.ExitCode, err
	}
	if err := copyExecOutput(req.Stderr, resp.Stderr); err != nil {
		return resp.ExitCode, err
	}
	return resp.ExitCode, nil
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

func (i *firecrackerInstance) Stop(ctx context.Context) error {
	// Send SendCtrlAltDel over Firecracker API socket, then terminate VMM if still alive.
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

	if i.cmd != nil && i.cmd.Process != nil {
		_ = i.cmd.Process.Kill()
		_ = i.cmd.Wait()
	}
	return nil
}

// RunFirecrackerGuestAgent is the in-guest vsock exec adapter. It listens on
// AF_VSOCK port 5000 and returns exit_code plus captured stdout/stderr.
func RunFirecrackerGuestAgent() error {
	ln, err := net.Listen("vsock", fmt.Sprintf("*:%d", fcGuestExecPort))
	if err != nil {
		return fmt.Errorf("listen vsock :%d: %w", fcGuestExecPort, err)
	}
	defer ln.Close()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go handleFirecrackerGuestExec(conn)
	}
}

func handleFirecrackerGuestExec(conn net.Conn) {
	defer conn.Close()
	var req firecrackerExecRequest
	if err := json.NewDecoder(conn).Decode(&req); err != nil {
		return
	}
	resp := runFirecrackerGuestCommand(req)
	_ = json.NewEncoder(conn).Encode(resp)
}

func runFirecrackerGuestCommand(req firecrackerExecRequest) firecrackerExecResponse {
	if len(req.Command) == 0 {
		return firecrackerExecResponse{ExitCode: 125, Stderr: "empty command"}
	}
	cmd := exec.Command(req.Command[0], req.Command[1:]...)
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
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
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

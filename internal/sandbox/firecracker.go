package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"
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

// BuildFirecrackerConfig generates a hardened per-session microVM specification and optional Jailer argv.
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

	vsockUDS := filepath.Join(spec.SessionStateDir, "fc.vsock")
	bootArgs := fmt.Sprintf(
		"console=ttyS0 reboot=k panic=1 pci=off init=/sbin/fusebox-guest-init fusebox.session=%s fusebox.workspace=%s fusebox.hostname=%s",
		spec.SessionID, ws, hn,
	)

	vmCfg := FirecrackerVMConfig{
		BootSource: FCBootSource{
			KernelImagePath: spec.KernelImagePath,
			BootArgs:        bootArgs,
		},
		Drives: []FCDrive{
			{
				DriveID:      "rootfs",
				PathOnHost:   spec.RootfsImagePath,
				IsRootDevice: true,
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
			UdsPath:  vsockUDS,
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

type FirecrackerDriver struct{}

func NewFirecrackerDriver() *FirecrackerDriver { return &FirecrackerDriver{} }

func (d *FirecrackerDriver) Name() string { return "firecracker" }

func (d *FirecrackerDriver) Start(ctx context.Context, spec SessionSpec) (Instance, error) {
	if _, err := os.Stat("/dev/kvm"); err != nil {
		return nil, fmt.Errorf("firecracker requires /dev/kvm hardware virtualization (%w); use 'namespace' or 'oci' driver on non-KVM hosts", err)
	}
	fcBin := spec.FirecrackerBin
	if fcBin == "" {
		var err error
		fcBin, err = exec.LookPath("firecracker")
		if err != nil {
			return nil, fmt.Errorf("firecracker binary not found in PATH: %w", err)
		}
	}
	if spec.KernelImagePath == "" || spec.RootfsImagePath == "" {
		return nil, fmt.Errorf("firecracker requires kernel_image_path and rootfs_image_path (see scripts/build-firecracker-rootfs.sh)")
	}

	vmCfg, _ := BuildFirecrackerConfig(spec)
	cfgJSON, err := json.MarshalIndent(vmCfg, "", "  ")
	if err != nil {
		return nil, err
	}
	cfgFile := filepath.Join(spec.SessionStateDir, "firecracker-config.json")
	if err := os.WriteFile(cfgFile, cfgJSON, 0600); err != nil {
		return nil, err
	}

	apiSock := filepath.Join(spec.SessionStateDir, "firecracker.sock")
	_ = os.Remove(apiSock)

	cmd := exec.CommandContext(ctx, fcBin, "--api-sock", apiSock, "--config-file", cfgFile)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start firecracker: %w", err)
	}

	// Wait briefly for API socket readiness.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(apiSock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	return &firecrackerInstance{
		id:      spec.SessionID,
		cmd:     cmd,
		apiSock: apiSock,
		vsock:   vmCfg.Vsock.UdsPath,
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
	// Connect to guest agent over Firecracker host-side vsock UDS ("CONNECT <port>\n" handshake).
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", i.vsock)
	if err != nil {
		return 125, fmt.Errorf("dial guest vsock %s: %w", i.vsock, err)
	}
	defer conn.Close()

	if _, err := fmt.Fprintf(conn, "CONNECT 5000\n"); err != nil {
		return 125, err
	}
	payload, _ := json.Marshal(map[string]any{
		"command": req.Command,
		"cwd":     req.Cwd,
		"env":     req.Env,
	})
	if _, err := conn.Write(append(payload, '\n')); err != nil {
		return 125, err
	}
	var resp struct {
		ExitCode int `json:"exit_code"`
	}
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return 125, err
	}
	return resp.ExitCode, nil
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

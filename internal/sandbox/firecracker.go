package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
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

type fcVsockExecRequest struct {
	Command     []string          `json:"command"`
	Cwd         string            `json:"cwd,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	StreamStdin bool              `json:"stream_stdin,omitempty"`
}

type fcVsockFrame struct {
	Kind     string `json:"kind,omitempty"` // "stdin", "stdin_eof", "stdout", "stderr", "exit", "error"
	Data     []byte `json:"data,omitempty"`
	Stdout   string `json:"stdout,omitempty"`
	Stderr   string `json:"stderr,omitempty"`
	ExitCode int    `json:"exit_code"`
	Message  string `json:"message,omitempty"`
}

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

// BuildFirecrackerConfig generates a hardened per-session microVM specification
// (read-only rootfs + ephemeral per-session scratch drive) and Jailer argv.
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
	scratchPath := spec.ScratchImagePath
	if scratchPath == "" {
		scratchPath = filepath.Join(spec.SessionStateDir, "fc-scratch.ext4")
	}

	vsockUDS := filepath.Join(spec.SessionStateDir, "fc.vsock")
	bootArgs := fmt.Sprintf(
		"ro console=ttyS0 reboot=k panic=1 pci=off init=/sbin/fusebox-guest-init fusebox.session=%s fusebox.workspace=%s fusebox.hostname=%s fusebox.scratch=/dev/vdb",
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
				IsReadOnly:   true,
			},
			{
				DriveID:      "scratch",
				PathOnHost:   scratchPath,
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
			UdsPath:  vsockUDS,
		},
	}

	fcBin := spec.FirecrackerBin
	if fcBin == "" {
		fcBin = "/usr/bin/firecracker"
	}
	jailerArgs := []string{
		"--id", sanitizeJailerID(spec.SessionID),
		"--exec-file", fcBin,
		"--uid", fmt.Sprintf("%d", os.Getuid()),
		"--gid", fmt.Sprintf("%d", os.Getgid()),
		"--chroot-base-dir", filepath.Join(spec.SessionStateDir, "jailer"),
	}
	return vmCfg, jailerArgs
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

func ensureSparseScratchImage(path string, sizeBytes int64) (bool, error) {
	if _, err := os.Stat(path); err == nil {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return false, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_EXCL, 0600)
	if err != nil {
		return false, err
	}
	if err := f.Truncate(sizeBytes); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return false, err
	}
	return true, f.Close()
}

// prepareFirecrackerLaunch builds the VMM command line, staging the jailer chroot when
// jailer is used (the default) or falling back to direct firecracker only when explicitly permitted.
func prepareFirecrackerLaunch(spec SessionSpec, fcBin, jailerBin string) (execBin string, execArgs []string, apiSockHost string, vsockHost string, scratchCreated string, err error) {
	spec.FirecrackerBin = fcBin
	vmCfg, jailerArgs := BuildFirecrackerConfig(spec)

	scratchPath := vmCfg.Drives[1].PathOnHost
	createdScratch, err := ensureSparseScratchImage(scratchPath, 256*1024*1024)
	if err != nil {
		return "", nil, "", "", "", fmt.Errorf("create scratch drive %s: %w", scratchPath, err)
	}
	if createdScratch {
		scratchCreated = scratchPath
	}
	cleanupScratch := func() {
		if scratchCreated != "" {
			_ = os.Remove(scratchCreated)
		}
	}

	if jailerBin != "" {
		jailID := sanitizeJailerID(spec.SessionID)
		chrootBase := filepath.Join(spec.SessionStateDir, "jailer")
		jailRoot := filepath.Join(chrootBase, filepath.Base(fcBin), jailID, "root")
		if err := os.MkdirAll(filepath.Join(jailRoot, "run"), 0700); err != nil {
			cleanupScratch()
			return "", nil, "", "", "", fmt.Errorf("mkdir jailer root: %w", err)
		}

		if err := stageFileIntoChroot(spec.KernelImagePath, filepath.Join(jailRoot, "vmlinux")); err != nil {
			cleanupScratch()
			return "", nil, "", "", "", fmt.Errorf("stage kernel into jailer root: %w", err)
		}
		if err := stageFileIntoChroot(spec.RootfsImagePath, filepath.Join(jailRoot, "rootfs.ext4")); err != nil {
			cleanupScratch()
			return "", nil, "", "", "", fmt.Errorf("stage rootfs into jailer root: %w", err)
		}
		if err := stageFileIntoChroot(scratchPath, filepath.Join(jailRoot, "scratch.ext4")); err != nil {
			cleanupScratch()
			return "", nil, "", "", "", fmt.Errorf("stage scratch drive into jailer root: %w", err)
		}

		vmCfg.BootSource.KernelImagePath = "/vmlinux"
		vmCfg.Drives[0].PathOnHost = "/rootfs.ext4"
		vmCfg.Drives[1].PathOnHost = "/scratch.ext4"
		vmCfg.Vsock.UdsPath = "/fc.vsock"

		cfgJSON, mErr := json.MarshalIndent(vmCfg, "", "  ")
		if mErr != nil {
			cleanupScratch()
			return "", nil, "", "", "", mErr
		}
		if err := os.WriteFile(filepath.Join(jailRoot, "firecracker-config.json"), cfgJSON, 0600); err != nil {
			cleanupScratch()
			return "", nil, "", "", "", err
		}

		apiSockHost = filepath.Join(jailRoot, "run", "firecracker.socket")
		vsockHost = filepath.Join(jailRoot, "fc.vsock")
		_ = os.Remove(apiSockHost)
		_ = os.Remove(vsockHost)

		args := append([]string{}, jailerArgs...)
		args = append(args, "--", "--api-sock", "/run/firecracker.socket", "--config-file", "/firecracker-config.json")
		return jailerBin, args, apiSockHost, vsockHost, scratchCreated, nil
	}

	cfgJSON, err := json.MarshalIndent(vmCfg, "", "  ")
	if err != nil {
		cleanupScratch()
		return "", nil, "", "", "", err
	}
	cfgFile := filepath.Join(spec.SessionStateDir, "firecracker-config.json")
	if err := os.WriteFile(cfgFile, cfgJSON, 0600); err != nil {
		cleanupScratch()
		return "", nil, "", "", "", err
	}
	apiSockHost = filepath.Join(spec.SessionStateDir, "firecracker.sock")
	_ = os.Remove(apiSockHost)
	_ = os.Remove(vmCfg.Vsock.UdsPath)

	return fcBin, []string{"--api-sock", apiSockHost, "--config-file", cfgFile}, apiSockHost, vmCfg.Vsock.UdsPath, scratchCreated, nil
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

	jailerBin := spec.JailerBin
	if jailerBin == "" {
		if lp, err := exec.LookPath("jailer"); err == nil {
			jailerBin = lp
		} else if !spec.AllowUnjailedFirecracker {
			return nil, fmt.Errorf("firecracker jailer binary not found in PATH (%w); install jailer or set AllowUnjailedFirecracker=true", err)
		}
	}

	execBin, execArgs, apiSock, vsockPath, scratchCreated, err := prepareFirecrackerLaunch(spec, fcBin, jailerBin)
	if err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, execBin, execArgs...)
	if err := cmd.Start(); err != nil {
		if scratchCreated != "" {
			_ = os.Remove(scratchCreated)
		}
		return nil, fmt.Errorf("start %s: %w", filepath.Base(execBin), err)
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
		id:             spec.SessionID,
		cmd:            cmd,
		apiSock:        apiSock,
		vsock:          vsockPath,
		ephemeralDrive: scratchCreated,
	}, nil
}

type firecrackerInstance struct {
	id             string
	cmd            *exec.Cmd
	apiSock        string
	vsock          string
	ephemeralDrive string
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

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	if _, err := fmt.Fprintf(conn, "CONNECT 5000\n"); err != nil {
		return 125, err
	}

	execReq := fcVsockExecRequest{
		Command:     req.Command,
		Cwd:         req.Cwd,
		Env:         req.Env,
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

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "OK ") {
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
			if frame.Stdout != "" && req.Stdout != nil {
				_, _ = io.WriteString(req.Stdout, frame.Stdout)
			}
			if frame.Stderr != "" && req.Stderr != nil {
				_, _ = io.WriteString(req.Stderr, frame.Stderr)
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
	if i.ephemeralDrive != "" {
		_ = os.Remove(i.ephemeralDrive)
	}
	return nil
}

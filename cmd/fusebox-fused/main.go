package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/devlink123/fuse-box/internal/fusefs"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	serverURL := flag.String("server", "ws://127.0.0.1:8765/v1/tunnel", "Host Agent WebSocket tunnel URL")
	token := flag.String("token", os.Getenv("FUSEBOX_TOKEN"), "Tunnel Bearer authentication token")
	sessionID := flag.String("session", "", "Session identifier")
	mountPoint := flag.String("mount", "/workspace", "Local directory to mount FUSE workspace on")
	ctrlSock := flag.String("control-sock", "/tmp/fusebox-ctrl.sock", "Unix domain socket path for proxy-bash")
	vprocDir := flag.String("vproc-dir", "/tmp/fusebox-vproc", "Directory for synthetic /proc and /sys files")
	allowOther := flag.Bool("allow-other", false, "Enable FUSE allow_other mount option")
	debug := flag.Bool("debug-fuse", false, "Enable verbose FUSE kernel debug logging")
	simRTT := flag.Duration("simulated-rtt", 0, "Artificial RTT latency for testing")
	var forwards stringSliceFlag
	flag.Var(&forwards, "forward", "TCP port forward in [localPort:]remotePort format (repeatable)")
	flag.Parse()

	ctrl := fusefs.NewController(fusefs.ControllerConfig{
		ServerURL:      *serverURL,
		AuthToken:      *token,
		SessionID:      *sessionID,
		WorkspaceMount: *mountPoint,
		ControlSock:    *ctrlSock,
		VProcDir:       *vprocDir,
		SimulatedRTT:   *simRTT,
	})
	if err := ctrl.Connect(context.Background()); err != nil {
		log.Fatalf("connect to host agent %s failed: %v", *serverURL, err)
	}
	defer ctrl.Close()

	for _, spec := range forwards {
		localPort, remotePort, err := parsePortSpec(spec)
		if err != nil {
			log.Fatalf("invalid --forward %q: %v", spec, err)
		}
		addr, err := ctrl.PortForwarder().Bind(fmt.Sprintf("127.0.0.1:%d", localPort), "127.0.0.1", remotePort)
		if err != nil {
			log.Fatalf("port forward %s failed: %v", spec, err)
		}
		log.Printf("forwarding local %s -> host 127.0.0.1:%d", addr, remotePort)
	}

	mnt, err := fusefs.MountFUSE(*mountPoint, ctrl, fusefs.MountOptions{
		AllowOther: *allowOther,
		Debug:      *debug,
	})
	if err != nil {
		log.Fatalf("mount FUSE on %s failed: %v", *mountPoint, err)
	}
	log.Printf("fusebox-fused mounted %s (session=%s, control_sock=%s)", *mountPoint, ctrl.SessionID(), *ctrlSock)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Printf("unmounting %s...", *mountPoint)
	_ = mnt.Unmount()
}

func parsePortSpec(s string) (int, int, error) {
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

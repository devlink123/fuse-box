package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/devlink123/fuse-box/internal/sandbox"
)

func main() {
	execPort := flag.Uint("port", uint(sandbox.DefaultVsockExecPort), "AF_VSOCK port for host->guest exec RPCs")
	hostCID := flag.Uint("host-cid", uint(sandbox.VsockHostCID), "KVM host virtio-vsock CID (VMADDR_CID_HOST = 2)")

	bridgeControl := flag.Bool("bridge-control", false, "bridge guest control Unix socket to host vsock control port")
	controlSock := flag.String("control-sock", "", "guest control Unix socket path (defaults to /opt/fusebox/run/ctrl.sock when control bridge is enabled)")
	controlVsockPort := flag.Uint("control-vsock-port", 0, "host AF_VSOCK port for control socket bridge (defaults to 5001 when enabled)")

	tunnelListen := flag.String("tunnel-listen", "", "optional guest loopback TCP address (e.g. 127.0.0.1:8765) bridged to host authenticating tunnel vsock port")
	tunnelVsockPort := flag.Uint("tunnel-vsock-port", uint(sandbox.DefaultVsockTunnelPort), "host AF_VSOCK port for authenticating WebSocket tunnel bridge")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Enable guest ControlSocketRelay when explicitly requested via -bridge-control,
	// -control-vsock-port > 0, or -control-sock != "". Default no-flag invocation
	// preserves backward compatibility (exec listener on port 5000 only).
	enableControlBridge := *bridgeControl || *controlVsockPort > 0 || *controlSock != ""
	var ctrlRelay *sandbox.ControlSocketRelay
	if enableControlBridge {
		sockPath := *controlSock
		if sockPath == "" {
			sockPath = sandbox.DefaultGuestControlSock
		}
		port := uint32(*controlVsockPort)
		if port == 0 {
			port = sandbox.DefaultVsockControlPort
		}
		var err error
		ctrlRelay, err = sandbox.StartControlSocketRelay(sandbox.ControlSocketRelayConfig{
			ListenSock: sockPath,
			DirMode:    0755,
			SocketMode: 0666,
			HostCID:    uint32(*hostCID),
			HostPort:   port,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "fusebox-guest-agent: start control socket relay: %v\n", err)
			os.Exit(1)
		}
		defer ctrlRelay.Close()
	}

	var tunnelRelay *sandbox.TunnelLoopbackRelay
	if *tunnelListen != "" {
		port := uint32(*tunnelVsockPort)
		if port == 0 {
			port = sandbox.DefaultVsockTunnelPort
		}
		var err error
		tunnelRelay, err = sandbox.StartTunnelLoopbackRelay(sandbox.TunnelLoopbackRelayConfig{
			ListenAddr: *tunnelListen,
			HostCID:    uint32(*hostCID),
			HostPort:   port,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "fusebox-guest-agent: start tunnel loopback relay: %v\n", err)
			os.Exit(1)
		}
		defer tunnelRelay.Close()
	}

	if err := sandbox.RunFirecrackerGuestExecServer(ctx, uint32(*execPort)); err != nil {
		fmt.Fprintf(os.Stderr, "fusebox-guest-agent: %v\n", err)
		os.Exit(1)
	}
}

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/devlink123/fuse-box/internal/agent"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/transport"
)

// connectFlags are used by `fusebox-agent connect` (reverse mode: this PC dials the sandbox or relay).
type connectFlags struct {
	Server          string
	Fingerprint     string
	Device          string
	Workspace       string
	RequireTLS      bool
	AllowInsecureWS bool
}

func (c *connectFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&c.Server, "server", os.Getenv("FUSEBOX_SERVER"),
		"connect: reverse endpoint printed by `fusebox-sandbox --listen` or `fusebox-relay`, e.g. wss://vps:8765/v1/relay/agent (env FUSEBOX_SERVER)")
	fs.StringVar(&c.Fingerprint, "server-fingerprint", os.Getenv("FUSEBOX_SERVER_FINGERPRINT"),
		"connect: pin the remote TLS certificate SHA-256 (sha256:<hex>); required for self-signed wss://")
	fs.StringVar(&c.Device, "device", os.Getenv("FUSEBOX_DEVICE"),
		"connect: device identifier for fusebox-relay registration (default: sanitized hostname; env FUSEBOX_DEVICE)")
	fs.StringVar(&c.Workspace, "workspace", os.Getenv("FUSEBOX_WORKSPACE"),
		"connect: workspace identifier for fusebox-relay registration (default: sanitized --root folder name; env FUSEBOX_WORKSPACE)")
	fs.BoolVar(&c.RequireTLS, "require-tls", false,
		"connect: refuse plaintext ws:// even to loopback/LAN addresses")
	fs.BoolVar(&c.AllowInsecureWS, "allow-insecure-ws", false,
		"connect: allow plaintext ws:// to public (non-private) addresses (unsafe: token and files can be intercepted)")
}

func (c *connectFlags) validate(token string) error {
	if strings.TrimSpace(c.Server) == "" {
		return errors.New("--server is required (e.g. --server wss://<sandbox-host>:8765/v1/reverse)")
	}
	if strings.TrimSpace(token) == "" {
		return errors.New("--token / FUSEBOX_TOKEN is required in connect mode")
	}
	if c.RequireTLS && c.AllowInsecureWS {
		return errors.New("--require-tls and --allow-insecure-ws are mutually exclusive")
	}
	if _, err := transport.NormalizeFingerprint(c.Fingerprint); err != nil {
		return err
	}
	if d := strings.TrimSpace(c.Device); d != "" && !transport.ValidateRelayID(d) {
		return fmt.Errorf("invalid --device %q (must be 1..64 chars from [A-Za-z0-9._-])", c.Device)
	}
	if w := strings.TrimSpace(c.Workspace); w != "" && !transport.ValidateRelayID(w) {
		return fmt.Errorf("invalid --workspace %q (must be 1..64 chars from [A-Za-z0-9._-])", c.Workspace)
	}
	return nil
}

func resolveRelayIdentity(cf connectFlags, hostRoot string) (deviceID, workspaceID string) {
	deviceID = strings.TrimSpace(cf.Device)
	if deviceID == "" {
		hn, _ := os.Hostname()
		deviceID = transport.SanitizeRelayID(hn, "host")
	}
	workspaceID = strings.TrimSpace(cf.Workspace)
	if workspaceID == "" {
		workspaceID = transport.SanitizeRelayID(filepath.Base(hostRoot), "workspace")
	}
	return deviceID, workspaceID
}

func runConnect(ag *agent.Agent, cf connectFlags, mapper *pathmap.Mapper) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	deviceID, workspaceID := resolveRelayIdentity(cf, mapper.HostRoot())
	log.Printf("fusebox-agent connect: dialing %s (target=%s/%s, root=%s, windows_semantics=%v)",
		transport.RedactURL(cf.Server), deviceID, workspaceID, mapper.HostRoot(), mapper.WindowsSemantics())
	err := ag.Connect(ctx, transport.ReverseDialerConfig{
		URL:         cf.Server,
		DeviceID:    deviceID,
		WorkspaceID: workspaceID,
		Security: transport.DialSecurity{
			Fingerprint:     cf.Fingerprint,
			RequireTLS:      cf.RequireTLS,
			AllowInsecureWS: cf.AllowInsecureWS,
		},
		Logf: func(format string, args ...any) {
			log.Printf("fusebox-agent: "+format, args...)
		},
	})
	log.Printf("shutting down fusebox-agent...")
	_ = ag.Close()
	time.Sleep(50 * time.Millisecond)
	if err != nil {
		return fmt.Errorf("fusebox-agent connect: %w", err)
	}
	return nil
}

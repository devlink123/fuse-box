package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/devlink123/fuse-box/internal/agent"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/transport"
)

// connectFlags are used by `fusebox-agent connect` (reverse mode: this PC dials the sandbox).
type connectFlags struct {
	Server          string
	Fingerprint     string
	RequireTLS      bool
	AllowInsecureWS bool
}

func (c *connectFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&c.Server, "server", os.Getenv("FUSEBOX_SERVER"),
		"connect: sandbox reverse endpoint printed by `fusebox-sandbox --listen`, e.g. wss://vps:8765/v1/reverse (env FUSEBOX_SERVER)")
	fs.StringVar(&c.Fingerprint, "server-fingerprint", os.Getenv("FUSEBOX_SERVER_FINGERPRINT"),
		"connect: pin the sandbox TLS certificate SHA-256 (sha256:<hex>, printed by fusebox-sandbox); required for self-signed wss://")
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
	return nil
}

func runConnect(ag *agent.Agent, cf connectFlags, mapper *pathmap.Mapper) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Printf("fusebox-agent connect: dialing %s (root=%s, windows_semantics=%v)", redactURL(cf.Server), mapper.HostRoot(), mapper.WindowsSemantics())
	err := ag.Connect(ctx, transport.ReverseDialerConfig{
		URL: cf.Server,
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

func redactURL(raw string) string {
	if i := strings.Index(raw, "?"); i >= 0 {
		return raw[:i]
	}
	return raw
}

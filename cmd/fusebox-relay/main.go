package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/transport"
)

func main() {
	args := os.Args[1:]
	sub := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}

	switch sub {
	case "serve":
		if err := runServe(args); err != nil {
			log.Fatalf("fusebox-relay: %v", err)
		}
	case "list":
		if err := runList(args, os.Stdout); err != nil {
			log.Fatalf("fusebox-relay list: %v", err)
		}
	default:
		log.Fatalf("unknown subcommand %q (usage: fusebox-relay [serve|list] [flags])", sub)
	}
}

type serveOptions struct {
	AgentListen            string
	AttachListen           string
	AllowNonLoopbackAttach bool
	UseTLS                 bool
	TLSCertFile            string
	TLSKeyFile             string
	AuthToken              string
	AttachToken            string
	DeviceTokensFile       string
	GracePeriod            time.Duration
	PingInterval           time.Duration
	MaxAgents              int
	MaxSandboxes           int
}

func parseServeArgs(args []string) (serveOptions, error) {
	fs := flag.NewFlagSet("fusebox-relay serve", flag.ContinueOnError)
	var opts serveOptions
	fs.StringVar(&opts.AgentListen, "agent-listen", "0.0.0.0:8765",
		"Public address for outbound `fusebox-agent connect` tunnels (/v1/relay/agent only)")
	fs.StringVar(&opts.AttachListen, "attach-listen", "127.0.0.1:8766",
		"Local-only address for `fusebox-sandbox` attach and `fusebox-relay list` (127.0.0.1:<port>, [::1]:<port>, or unix:///path)")
	fs.BoolVar(&opts.AllowNonLoopbackAttach, "allow-non-loopback-attach", false,
		"Allow binding --attach-listen on a non-loopback TCP address (unsafe unless isolated by firewall/VPN)")
	fs.BoolVar(&opts.UseTLS, "tls", true,
		"Enable TLS on --agent-listen (auto-generates and persists a self-signed ECDSA cert in ~/.config/fusebox/ when --tls-cert is empty)")
	fs.StringVar(&opts.TLSCertFile, "tls-cert", "", "PEM certificate file for --agent-listen (requires --tls-key)")
	fs.StringVar(&opts.TLSKeyFile, "tls-key", "", "PEM private key file for --agent-listen (requires --tls-cert)")
	fs.StringVar(&opts.AuthToken, "token", os.Getenv("FUSEBOX_TOKEN"),
		"Shared Bearer token for agents (fallback) and local attach/list (env FUSEBOX_TOKEN)")
	fs.StringVar(&opts.AttachToken, "attach-token", os.Getenv("FUSEBOX_ATTACH_TOKEN"),
		"Optional distinct Bearer token for local attach/list (defaults to --token; env FUSEBOX_ATTACH_TOKEN)")
	fs.StringVar(&opts.DeviceTokensFile, "device-tokens-file", "",
		"Optional JSON or key=token file mapping <device> or <device>/<workspace> to per-device Bearer tokens")
	fs.DurationVar(&opts.GracePeriod, "grace-period", 60*time.Second,
		"How long to hold a disconnected agent target slot in reconnecting state")
	fs.DurationVar(&opts.PingInterval, "ping-interval", 25*time.Second,
		"WebSocket keepalive ping interval for agent connections (0 uses default, negative disables)")
	fs.IntVar(&opts.MaxAgents, "max-agents", 256, "Maximum concurrent registered device/workspace targets")
	fs.IntVar(&opts.MaxSandboxes, "max-sandboxes", 256, "Maximum concurrent attached sandbox connections")

	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if fs.NArg() > 0 {
		return opts, fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
	}
	if (opts.TLSCertFile != "") != (opts.TLSKeyFile != "") {
		return opts, errors.New("--tls-cert and --tls-key must be set together")
	}
	if opts.TLSCertFile != "" && !opts.UseTLS {
		return opts, errors.New("--tls-cert/--tls-key cannot be combined with --tls=false")
	}
	if opts.GracePeriod <= 0 {
		return opts, errors.New("--grace-period must be positive")
	}
	return opts, nil
}

func runServe(args []string) error {
	opts, err := parseServeArgs(args)
	if err != nil {
		return err
	}

	var deviceTokens map[string]string
	if opts.DeviceTokensFile != "" {
		deviceTokens, err = loadDeviceTokensFile(opts.DeviceTokensFile)
		if err != nil {
			return err
		}
	}

	tokenGenerated := false
	if strings.TrimSpace(opts.AuthToken) == "" && strings.TrimSpace(opts.AttachToken) == "" {
		if len(deviceTokens) > 0 {
			return errors.New("--device-tokens-file requires --attach-token (or --token) so local attach/list has a known credential")
		}
		buf := make([]byte, 24)
		if _, err := rand.Read(buf); err != nil {
			return fmt.Errorf("generate token: %w", err)
		}
		opts.AuthToken = hex.EncodeToString(buf)
		tokenGenerated = true
	}

	var (
		tlsCfg      *tls.Config
		fingerprint string
	)
	if opts.UseTLS {
		var cert tls.Certificate
		if opts.TLSCertFile != "" {
			cert, fingerprint, err = transport.LoadListenCert(opts.TLSCertFile, opts.TLSKeyFile)
		} else {
			var dir string
			dir, err = transport.DefaultListenCertDir()
			if err == nil {
				cert, fingerprint, err = transport.LoadOrCreateListenCert(dir)
			}
		}
		if err != nil {
			return fmt.Errorf("load TLS certificate: %w", err)
		}
		tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}

	relay, err := transport.NewRelay(transport.RelayConfig{
		AgentListenAddr:        opts.AgentListen,
		AttachListenAddr:       opts.AttachListen,
		AllowNonLoopbackAttach: opts.AllowNonLoopbackAttach,
		AuthToken:              opts.AuthToken,
		AttachToken:            opts.AttachToken,
		DeviceTokens:           deviceTokens,
		AgentTLSConfig:         tlsCfg,
		GracePeriod:            opts.GracePeriod,
		PingInterval:           opts.PingInterval,
		MaxAgentConns:          opts.MaxAgents,
		MaxSandboxConns:        opts.MaxSandboxes,
		Logf: func(format string, a ...any) {
			log.Printf("fusebox-relay: "+format, a...)
		},
	})
	if err != nil {
		return err
	}

	boundAgent, boundAttach, err := relay.Start()
	if err != nil {
		return err
	}
	defer relay.Close()

	if opts.AllowNonLoopbackAttach && !strings.HasPrefix(opts.AttachListen, "unix://") {
		log.Printf("fusebox-relay: WARNING: --allow-non-loopback-attach is enabled on %s", boundAttach)
	}
	log.Printf("fusebox-relay:\n%s", relayBanner(opts, boundAgent, boundAttach, fingerprint, tokenGenerated))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	log.Printf("fusebox-relay: shutting down...")
	return relay.Close()
}

func relayBanner(opts serveOptions, boundAgent, boundAttach, fingerprint string, tokenGenerated bool) string {
	host, port, err := net.SplitHostPort(boundAgent)
	if err != nil {
		host, port = "", "8765"
	}
	if lh, _, err := net.SplitHostPort(opts.AgentListen); err == nil {
		host = lh
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "<this-host>"
	}
	scheme := "ws"
	if opts.UseTLS {
		scheme = "wss"
	}
	agentURL := fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(host, port), protocol.RelayAgentPath)

	var attachURL, listFlag string
	if strings.HasPrefix(opts.AttachListen, "unix://") {
		sockPath := strings.TrimPrefix(opts.AttachListen, "unix://")
		attachURL = fmt.Sprintf("ws+unix://%s:%s?target=<device>/<workspace>", sockPath, protocol.RelayAttachPath)
		listFlag = " --attach-addr unix://" + sockPath
	} else {
		attachURL = fmt.Sprintf("ws://%s%s?target=<device>/<workspace>", boundAttach, protocol.RelayAttachPath)
		listFlag = " --attach-addr http://" + boundAttach
	}

	var b strings.Builder
	fmt.Fprintf(&b, "  agent endpoint  : %s\n", agentURL)
	attachScope := " (local-only)"
	if opts.AllowNonLoopbackAttach && !strings.HasPrefix(opts.AttachListen, "unix://") {
		attachScope = " (WARNING: non-loopback attach enabled)"
	}
	fmt.Fprintf(&b, "  attach endpoint : %s%s\n", attachURL, attachScope)
	if fingerprint != "" {
		fmt.Fprintf(&b, "  TLS fingerprint : %s\n", fingerprint)
	} else {
		b.WriteString("  WARNING         : --tls=false: plaintext ws:// (agents accept it only for loopback/LAN targets)\n")
	}
	agentTokenArg := "--token \"$FUSEBOX_TOKEN\""
	attachTokenArg := "--token \"$FUSEBOX_TOKEN\""
	if tokenGenerated {
		agentTokenArg = "--token " + opts.AuthToken
		attachTokenArg = "--token " + opts.AuthToken
		b.WriteString("  generated a one-time token (pass --token / FUSEBOX_TOKEN to choose your own)\n")
	} else {
		if opts.DeviceTokensFile != "" && strings.TrimSpace(opts.AuthToken) == "" {
			agentTokenArg = "--token \"<device-token>\""
		}
		if strings.TrimSpace(opts.AttachToken) != "" && opts.AttachToken != opts.AuthToken {
			attachTokenArg = "--token \"$FUSEBOX_ATTACH_TOKEN\""
		}
	}
	b.WriteString("  connect a PC (no inbound port needed):\n    fusebox-agent connect --server " + agentURL)
	if fingerprint != "" {
		b.WriteString(" --server-fingerprint " + fingerprint)
	}
	b.WriteString(" --device <device> --workspace <workspace> " + agentTokenArg + " --root <project-dir>\n")
	b.WriteString("  attach a sandbox on this host:\n    fusebox-sandbox --server \"" + attachURL + "\" " + attachTokenArg + " -- <cmd>\n")
	b.WriteString("  list online devices:\n    fusebox-relay list" + listFlag + " " + attachTokenArg + "\n")
	return b.String()
}

// loadDeviceTokensFile parses a per-device/per-target token file in either JSON object format
// (`{"macbook":"tok1","win-pc/repo-a":"tok2"}`) or line-oriented `key=token` format.
func loadDeviceTokensFile(path string) (map[string]string, error) {
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
			log.Printf("fusebox-relay: WARNING: device tokens file %s is readable by group/others (mode %04o); recommend chmod 0600", path, fi.Mode().Perm())
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read device tokens file %s: %w", path, err)
	}
	trimmed := strings.TrimSpace(string(raw))
	out := make(map[string]string)
	if trimmed == "" {
		return nil, fmt.Errorf("device tokens file %s is empty", path)
	}

	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
			return nil, fmt.Errorf("parse JSON device tokens file %s: %w", path, err)
		}
	} else {
		sc := bufio.NewScanner(strings.NewReader(trimmed))
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				return nil, fmt.Errorf("%s:%d: expected <device>[/<workspace>]=<token>", path, lineNo)
			}
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("scan %s: %w", path, err)
		}
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("device tokens file %s contains no entries", path)
	}
	normalized := make(map[string]string, len(out))
	for k, v := range out {
		tk := strings.TrimSpace(k)
		tv := strings.TrimSpace(v)
		if tv == "" {
			return nil, fmt.Errorf("device tokens file %s: empty token for %q", path, k)
		}
		if err := validateDeviceTokenKey(tk); err != nil {
			return nil, fmt.Errorf("device tokens file %s: %w", path, err)
		}
		normalized[tk] = tv
	}
	return normalized, nil
}

func validateDeviceTokenKey(k string) error {
	if strings.Contains(k, "/") {
		dev, ws, ok := strings.Cut(k, "/")
		if !ok || strings.Contains(ws, "/") || !transport.ValidateRelayID(dev) || !transport.ValidateRelayID(ws) {
			return fmt.Errorf("invalid target key %q (want <device> or <device>/<workspace>)", k)
		}
		return nil
	}
	if !transport.ValidateRelayID(k) {
		return fmt.Errorf("invalid device key %q (want [A-Za-z0-9._-]+)", k)
	}
	return nil
}

func runList(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("fusebox-relay list", flag.ContinueOnError)
	defaultToken := os.Getenv("FUSEBOX_ATTACH_TOKEN")
	if defaultToken == "" {
		defaultToken = os.Getenv("FUSEBOX_TOKEN")
	}
	attachAddr := fs.String("attach-addr", "http://127.0.0.1:8766",
		"Relay local attach/admin address (http://127.0.0.1:8766, 127.0.0.1:8766, or unix:///path/to.sock)")
	token := fs.String("token", defaultToken, "Bearer token for local attach/list (env FUSEBOX_ATTACH_TOKEN or FUSEBOX_TOKEN)")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
	}

	targets, err := fetchRelayTargets(context.Background(), *attachAddr, *token)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(targets)
	}
	if len(targets) == 0 {
		_, err := fmt.Fprintln(out, "(no agents connected)")
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "TARGET\tSTATE\tSESSIONS\tREMOTE\tSINCE")
	for _, t := range targets {
		since := t.ConnectedSince
		if since == "" {
			since = "-"
		}
		remote := t.RemoteAddr
		if remote == "" {
			remote = "-"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n", t.Target, t.State, t.ActiveSessions, remote, since)
	}
	return tw.Flush()
}

func fetchRelayTargets(ctx context.Context, attachAddr, token string) ([]transport.RelayTargetStatus, error) {
	addr := strings.TrimSpace(attachAddr)
	if addr == "" {
		addr = "http://127.0.0.1:8766"
	}

	httpClient := &http.Client{Timeout: 10 * time.Second}
	var endpoint string
	if strings.HasPrefix(addr, "unix://") {
		sockPath := strings.TrimPrefix(addr, "unix://")
		tr := &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, "unix", sockPath)
			},
		}
		defer tr.CloseIdleConnections()
		httpClient.Transport = tr
		endpoint = "http://unix" + protocol.RelayListPath
	} else {
		if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
			addr = "http://" + addr
		}
		endpoint = strings.TrimRight(addr, "/") + protocol.RelayListPath
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("query relay %s: %w", transport.RedactURL(endpoint), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("relay %s returned HTTP %d: %s", transport.RedactURL(endpoint), resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var targets []transport.RelayTargetStatus
	if err := json.NewDecoder(resp.Body).Decode(&targets); err != nil {
		return nil, fmt.Errorf("decode relay list response: %w", err)
	}
	return targets, nil
}

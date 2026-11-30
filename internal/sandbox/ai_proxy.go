package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/devlink123/fuse-box/internal/transport"
)

const (
	// DefaultAIProxyGuestPort is the loopback port exposed inside the sandbox for the AI API proxy.
	DefaultAIProxyGuestPort = 18080
	// AIProxyManagedTokenPlaceholder replaces real API keys inside the container's synced settings.json.
	AIProxyManagedTokenPlaceholder = "fusebox-proxy-managed"
)

// AIProxyConfig configures the sandbox-external allowlisted AI API reverse proxy.
type AIProxyConfig struct {
	Enabled              bool
	UpstreamURL          string            // e.g. "https://open.bigmodel.cn/api/anthropic"
	AllowedHosts         []string          // optional additional allowlisted redirect hosts
	GuestPort            int               // container loopback port (default 18080)
	InjectHeaders        map[string]string // headers injected outside the sandbox (real API keys)
	AllowPrivateUpstream bool              // opt-in to allow loopback/LAN/CGNAT upstream IPs
	// LookupIP overrides DNS resolution in tests; nil uses net.DefaultResolver.
	LookupIP func(ctx context.Context, host string) ([]netip.Addr, error)
}

// AIAPIProxy is a host-side HTTP reverse proxy that lets an `--oci-network none` (or Namespace)
// sandbox call a strictly allowlisted upstream AI API while keeping real API keys outside the sandbox.
type AIAPIProxy struct {
	upstream     *url.URL
	allowedHosts map[string]struct{}
	inject       map[string]string
	allowPrivate bool
	tr           *http.Transport
	srv          *http.Server

	mu        sync.Mutex
	listeners []net.Listener
	closed    bool
}

// NewAIAPIProxy validates cfg and constructs a streaming-capable allowlisted AI API proxy.
func NewAIAPIProxy(cfg AIProxyConfig) (*AIAPIProxy, error) {
	rawURL := strings.TrimSpace(cfg.UpstreamURL)
	if rawURL == "" {
		return nil, errors.New("ai proxy requires an upstream URL (e.g. --ai-proxy-upstream https://api.anthropic.com)")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse ai proxy upstream %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("ai proxy upstream must use http:// or https:// (got %q)", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("ai proxy upstream %q has no host", rawURL)
	}

	allowed := map[string]struct{}{
		strings.ToLower(u.Hostname()): {},
	}
	for _, h := range cfg.AllowedHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			allowed[h] = struct{}{}
		}
	}

	inject := make(map[string]string, len(cfg.InjectHeaders))
	for k, v := range cfg.InjectHeaders {
		k = strings.TrimSpace(k)
		if k != "" {
			inject[http.CanonicalHeaderKey(k)] = v
		}
	}

	p := &AIAPIProxy{
		upstream:     u,
		allowedHosts: allowed,
		inject:       inject,
		allowPrivate: cfg.AllowPrivateUpstream,
	}

	lookup := cfg.LookupIP
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			if ip, pErr := netip.ParseAddr(strings.Trim(host, "[]")); pErr == nil {
				return []netip.Addr{ip.Unmap()}, nil
			}
			addrs, lErr := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if lErr != nil {
				return nil, lErr
			}
			out := make([]netip.Addr, 0, len(addrs))
			for _, a := range addrs {
				out = append(out, a.Unmap())
			}
			return out, nil
		}
	}

	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if _, ok := p.allowedHosts[strings.ToLower(host)]; !ok {
				return nil, fmt.Errorf("ai proxy: upstream host %q is not in allowlist", host)
			}
			ips, err := lookup(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("ai proxy: resolve %s: %w", host, err)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("ai proxy: resolve %s: no addresses", host)
			}
			if !p.allowPrivate {
				for _, ip := range ips {
					if !ip.IsGlobalUnicast() || transport.ClassifyAddr(ip) != transport.ScopePublic {
						return nil, fmt.Errorf("ai proxy: refusing non-public upstream IP %s for %s (pass --ai-proxy-allow-private to opt in)", ip, host)
					}
				}
			}
			d := net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
			var lastErr error
			for _, ip := range ips {
				c, dErr := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dErr == nil {
					return c, nil
				}
				lastErr = dErr
			}
			return nil, lastErr
		},
	}

	p.tr = tr
	rp := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1, // Immediate flush for SSE token streaming (text/event-stream).
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(p.upstream)
			pr.Out.Host = p.upstream.Host
			// Never leak container loopback forwarding headers upstream.
			pr.Out.Header.Del("X-Forwarded-For")
			pr.Out.Header.Del("X-Forwarded-Host")
			pr.Out.Header.Del("X-Forwarded-Proto")
			// Strip container placeholder auth headers and inject real upstream headers outside sandbox.
			if len(p.inject) > 0 {
				pr.Out.Header.Del("Authorization")
				pr.Out.Header.Del("X-Api-Key")
				for k, v := range p.inject {
					pr.Out.Header.Set(k, v)
				}
			}
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			// Never leak raw host DNS/IP/dial errors to the untrusted sandbox.
			http.Error(w, "fusebox ai-proxy: upstream request failed", http.StatusBadGateway)
		},
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			http.Error(w, "CONNECT tunneling is disabled by fusebox ai-proxy", http.StatusMethodNotAllowed)
			return
		}
		if hasDotDotSegment(r.URL.Path) || hasDotDotSegment(r.URL.EscapedPath()) {
			http.Error(w, "invalid request path", http.StatusBadRequest)
			return
		}
		r.URL.Path = path.Clean("/" + r.URL.Path)
		rp.ServeHTTP(w, r)
	})

	p.srv = &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
	}
	return p, nil
}

// ServeListener serves the AI API proxy on ln (Unix socket or TCP listener) until Close.
func (p *AIAPIProxy) ServeListener(ln net.Listener) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = ln.Close()
		return errors.New("ai proxy closed")
	}
	p.listeners = append(p.listeners, ln)
	p.mu.Unlock()

	go func() {
		_ = p.srv.Serve(ln)
	}()
	return nil
}

// Close shuts down the proxy HTTP server and closes all attached listeners.
func (p *AIAPIProxy) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	lns := append([]net.Listener(nil), p.listeners...)
	p.listeners = nil
	p.mu.Unlock()

	err := p.srv.Close()
	if p.tr != nil {
		p.tr.CloseIdleConnections()
	}
	for _, ln := range lns {
		_ = ln.Close()
	}
	return err
}

func hasDotDotSegment(p string) bool {
	if strings.Contains(strings.ToLower(p), "%2e") {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// ExtractAIProxyFromClaudeSettings reads ANTHROPIC_BASE_URL and ANTHROPIC_AUTH_TOKEN /
// ANTHROPIC_API_KEY from <claudeDir>/settings.json on the host so the proxy can forward requests
// and inject credentials outside the sandbox.
func ExtractAIProxyFromClaudeSettings(claudeDir string) (upstreamURL string, headers map[string]string, err error) {
	if strings.TrimSpace(claudeDir) == "" {
		return "", nil, nil
	}
	raw, err := os.ReadFile(filepath.Join(claudeDir, "settings.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil, nil
		}
		return "", nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", nil, fmt.Errorf("parse %s/settings.json: %w", claudeDir, err)
	}
	envMap, _ := doc["env"].(map[string]any)
	if len(envMap) == 0 {
		return "", nil, nil
	}
	if u, ok := envMap["ANTHROPIC_BASE_URL"].(string); ok {
		upstreamURL = strings.TrimSpace(u)
	}
	headers = make(map[string]string)
	if tok, ok := envMap["ANTHROPIC_AUTH_TOKEN"].(string); ok && strings.TrimSpace(tok) != "" && tok != AIProxyManagedTokenPlaceholder {
		headers["Authorization"] = "Bearer " + strings.TrimSpace(tok)
		headers["X-Api-Key"] = strings.TrimSpace(tok)
	}
	if key, ok := envMap["ANTHROPIC_API_KEY"].(string); ok && strings.TrimSpace(key) != "" && key != AIProxyManagedTokenPlaceholder {
		headers["X-Api-Key"] = strings.TrimSpace(key)
		if _, exists := headers["Authorization"]; !exists {
			headers["Authorization"] = "Bearer " + strings.TrimSpace(key)
		}
	}
	return upstreamURL, headers, nil
}

// RewriteSyncedClaudeSettingsForProxy updates the session-private homeDir/.claude/settings.json
// so Claude inside the sandbox targets localProxyURL (e.g. http://127.0.0.1:18080) and never
// holds real API keys on disk inside the sandbox.
func RewriteSyncedClaudeSettingsForProxy(sessionHome, localProxyURL string) error {
	settingsPath := filepath.Join(sessionHome, ".claude", "settings.json")
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	envMap, ok := doc["env"].(map[string]any)
	if !ok || envMap == nil {
		envMap = make(map[string]any)
		doc["env"] = envMap
	}
	envMap["ANTHROPIC_BASE_URL"] = localProxyURL
	if v, ok := envMap["ANTHROPIC_AUTH_TOKEN"].(string); ok && strings.TrimSpace(v) != "" {
		envMap["ANTHROPIC_AUTH_TOKEN"] = AIProxyManagedTokenPlaceholder
	}
	if v, ok := envMap["ANTHROPIC_API_KEY"].(string); ok && strings.TrimSpace(v) != "" {
		envMap["ANTHROPIC_API_KEY"] = AIProxyManagedTokenPlaceholder
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	return os.WriteFile(settingsPath, out, 0o600)
}

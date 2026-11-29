package transport

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// ErrFingerprintMismatch is returned when a pinned server certificate does not match.
var ErrFingerprintMismatch = errors.New("server TLS certificate fingerprint mismatch")

// ErrInsecureTransport is returned when a plaintext ws:// target is refused by DialSecurity.
var ErrInsecureTransport = errors.New("insecure plaintext transport refused")

// ErrInvalidDialConfig wraps malformed server URLs / fingerprints (not retryable).
var ErrInvalidDialConfig = errors.New("invalid reverse-connect configuration")

// AddrScope classifies where a dial target lives.
type AddrScope int

const (
	ScopeLoopback AddrScope = iota
	ScopeLAN
	ScopePublic
)

func (s AddrScope) String() string {
	switch s {
	case ScopeLoopback:
		return "loopback"
	case ScopeLAN:
		return "lan"
	default:
		return "public"
	}
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// ClassifyAddr reports whether ip is loopback, private/LAN (RFC1918, link-local, IPv6 ULA,
// CGNAT 100.64/10 as used by Tailscale), or public.
func ClassifyAddr(ip netip.Addr) AddrScope {
	ip = ip.Unmap()
	switch {
	case !ip.IsValid():
		return ScopePublic
	case ip.IsLoopback():
		return ScopeLoopback
	case ip.IsPrivate(), ip.IsLinkLocalUnicast(), cgnatPrefix.Contains(ip):
		return ScopeLAN
	default:
		return ScopePublic
	}
}

// ClassifyAddrs returns the widest scope among ips (any public address makes the set public).
func ClassifyAddrs(ips []netip.Addr) AddrScope {
	if len(ips) == 0 {
		return ScopePublic
	}
	scope := ScopeLoopback
	for _, ip := range ips {
		if s := ClassifyAddr(ip); s > scope {
			scope = s
		}
	}
	return scope
}

// DialSecurity controls how `fusebox-agent connect` authenticates the sandbox it dials.
//
// Rules:
//   - wss:// is always allowed. With Fingerprint set, the leaf certificate SHA-256 must match
//     (self-signed OK); otherwise the system CA pool (or RootCAs) verifies the chain + hostname.
//   - ws:// to loopback is allowed silently unless RequireTLS is set.
//   - ws:// to LAN addresses (every resolved IP must be private/link-local/ULA/CGNAT) is allowed
//     with a warning unless RequireTLS is set. Internal DNS names are resolved and checked.
//   - ws:// to anything else is refused unless AllowInsecureWS is set.
//
// Plaintext connections dial only the IPs that passed the check (no DNS rebinding window).
type DialSecurity struct {
	Fingerprint     string
	RequireTLS      bool
	AllowInsecureWS bool
	RootCAs         *x509.CertPool
	// LookupIP resolves host names; nil uses net.DefaultResolver.
	LookupIP func(ctx context.Context, host string) ([]netip.Addr, error)
}

// DialPlan is the outcome of evaluating a target URL against DialSecurity.
type DialPlan struct {
	URL         *url.URL
	Scope       AddrScope
	TLS         *tls.Config
	NetDial     func(ctx context.Context, network, addr string) (net.Conn, error)
	Warning     string
	Fingerprint string // normalized "sha256:<hex>" when pinned
}

// NormalizeFingerprint accepts "sha256:AB:CD..." / "AB:CD..." / "abcd..." and returns "sha256:<lowercase hex>".
func NormalizeFingerprint(fp string) (string, error) {
	s := strings.TrimSpace(fp)
	if s == "" {
		return "", nil
	}
	if i := strings.Index(s, ":"); i > 0 && strings.EqualFold(s[:i], "sha256") {
		s = s[i+1:]
	}
	s = strings.ToLower(strings.NewReplacer(":", "", " ", "", "-", "").Replace(s))
	if len(s) != sha256.Size*2 {
		return "", fmt.Errorf("invalid SHA-256 fingerprint %q (want 64 hex digits)", fp)
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", fmt.Errorf("invalid SHA-256 fingerprint %q: %v", fp, err)
	}
	return "sha256:" + s, nil
}

// CertFingerprint returns "sha256:<hex>" of a DER certificate (same digest as `openssl x509 -fingerprint -sha256`).
func CertFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (s DialSecurity) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	if s.LookupIP != nil {
		return s.LookupIP(ctx, host)
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.Unmap())
	}
	return out, nil
}

// PlanDial resolves and evaluates rawURL. Policy refusals wrap ErrInsecureTransport; DNS failures do not.
func PlanDial(ctx context.Context, rawURL string, sec DialSecurity) (*DialPlan, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("%w: parse server URL: %v", ErrInvalidDialConfig, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ws" && scheme != "wss" {
		return nil, fmt.Errorf("%w: server URL must use ws:// or wss:// (got %q)", ErrInvalidDialConfig, rawURL)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: server URL %q has no host", ErrInvalidDialConfig, rawURL)
	}
	port := u.Port()
	if port == "" {
		if scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}
	fp, err := NormalizeFingerprint(sec.Fingerprint)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidDialConfig, err)
	}
	if sec.RequireTLS && sec.AllowInsecureWS {
		return nil, fmt.Errorf("%w: RequireTLS and AllowInsecureWS are mutually exclusive", ErrInvalidDialConfig)
	}
	if fp != "" && scheme != "wss" {
		return nil, fmt.Errorf("%w: --server-fingerprint requires a wss:// server URL", ErrInvalidDialConfig)
	}

	if scheme == "wss" {
		scope := ScopePublic
		if ip, pErr := netip.ParseAddr(strings.Trim(host, "[]")); pErr == nil {
			scope = ClassifyAddr(ip)
		} else if sec.LookupIP != nil {
			if ips, lErr := sec.LookupIP(ctx, host); lErr == nil && len(ips) > 0 {
				scope = ClassifyAddrs(ips)
			}
		}
		tcfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: sec.RootCAs}
		if fp != "" {
			want := fp
			// Pinning replaces CA/hostname verification: the exact leaf certificate is trusted.
			tcfg.InsecureSkipVerify = true
			tcfg.VerifyConnection = func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return fmt.Errorf("%w: no certificate presented", ErrFingerprintMismatch)
				}
				got := CertFingerprint(cs.PeerCertificates[0].Raw)
				if got != want {
					return fmt.Errorf("%w: got %s, want %s", ErrFingerprintMismatch, got, want)
				}
				return nil
			}
		}
		return &DialPlan{URL: u, Scope: scope, TLS: tcfg, Fingerprint: fp}, nil
	}

	// Plaintext ws://: resolve and classify IPs fail-closed.
	if sec.RequireTLS {
		return nil, fmt.Errorf("%w: --require-tls set but %s is ws:// (use wss://)", ErrInsecureTransport, rawURL)
	}
	ips, err := sec.lookup(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("resolve %s: no addresses", host)
	}
	plan := &DialPlan{URL: u, Scope: ClassifyAddrs(ips)}
	switch plan.Scope {
	case ScopeLoopback:
	case ScopeLAN:
		plan.Warning = fmt.Sprintf("connecting over plaintext ws:// to LAN address(es) %v: the token and workspace traffic are visible to anyone on this network; use wss:// with --server-fingerprint or --require-tls on untrusted networks", ips)
	default:
		if !sec.AllowInsecureWS {
			return nil, fmt.Errorf("%w: %s resolves to non-private address(es) %v; use wss:// (with --server-fingerprint for self-signed certs) or pass --allow-insecure-ws", ErrInsecureTransport, rawURL, ips)
		}
		plan.Warning = fmt.Sprintf("--allow-insecure-ws: connecting over plaintext ws:// to public address(es) %v; the token and all workspace traffic can be intercepted", ips)
	}
	verified := append([]netip.Addr(nil), ips...)
	plan.NetDial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		var lastErr error
		for _, ip := range verified {
			c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return c, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
	return plan, nil
}

// RedactURL strips userinfo passwords, query parameters, and fragments before logging a URL.
func RedactURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			return raw[:i]
		}
		return raw
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.Redacted()
}

// isFatalTLSError reports TLS trust failures that retrying cannot fix.
func isFatalTLSError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrFingerprintMismatch) {
		return true
	}
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var he x509.HostnameError
	var tv *tls.CertificateVerificationError
	return errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &he) || errors.As(err, &tv)
}

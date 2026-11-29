package policy

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestIsPrivateLANRanges(t *testing.T) {
	allow := []string{
		"127.0.0.1",
		"::1",
		"10.8.0.2",
		"172.16.4.1",
		"192.168.1.50",
		"169.254.1.1",
		"100.64.0.10",
		"100.127.255.254",
		"fd12:3456:789a::1",
		"fe80::1",
		"::ffff:10.0.0.1",
		"::ffff:100.64.0.1",
	}
	deny := []string{
		"1.1.1.1",
		"8.8.8.8",
		"100.63.255.255",
		"100.128.0.1",
		"2001:4860:4860::8888",
		"::ffff:8.8.8.8",
	}
	for _, s := range allow {
		ip := net.ParseIP(s)
		if ip == nil || !IsPrivateLAN(ip) {
			t.Fatalf("expected private/LAN %q", s)
		}
	}
	for _, s := range deny {
		ip := net.ParseIP(s)
		if ip == nil || IsPrivateLAN(ip) {
			t.Fatalf("expected public %q to be denied", s)
		}
	}
	if IsPrivateLAN(nil) {
		t.Fatal("nil IP must not be treated as LAN")
	}
}

func TestDefaultPolicyAllowsLANPortsAndDeniesPublicSources(t *testing.T) {
	eng := NewEngine(DefaultConfig(), nil)
	if !eng.IsSourceAllowed(net.ParseIP("127.0.0.1")) {
		t.Fatal("loopback source must be allowed")
	}
	if !eng.IsSourceAllowed(net.ParseIP("10.0.0.5")) {
		t.Fatal("RFC1918 source must be allowed by default")
	}
	if !eng.IsSourceAllowed(net.ParseIP("100.64.0.10")) {
		t.Fatal("100.64.0.0/10 overlay source must be allowed by default")
	}
	if !eng.IsSourceAllowed(net.ParseIP("fd00::1")) {
		t.Fatal("IPv6 ULA source must be allowed by default")
	}
	if eng.IsSourceAllowed(net.ParseIP("8.8.8.8")) {
		t.Fatal("public internet source must be denied by default")
	}
	if eng.IsSourceAllowed(nil) {
		t.Fatal("nil source must be denied")
	}

	if !eng.IsPortAllowed("127.0.0.1", 5173) {
		t.Fatal("default policy must allow localhost:5173 for LAN/loopback (typical --forward 5173:5173)")
	}
	if !eng.IsPortAllowedFrom("127.0.0.1", 3333, net.ParseIP("192.168.1.20")) {
		t.Fatal("LAN peer must be able to forward an unlisted localhost port")
	}
	if eng.IsPortAllowedFrom("127.0.0.1", 5173, net.ParseIP("8.8.8.8")) {
		t.Fatal("public source must not forward localhost ports by default")
	}
	if eng.IsPortAllowedFrom("1.1.1.1", 5173, net.ParseIP("10.0.0.5")) {
		t.Fatal("non-loopback destinations stay denied even for LAN peers")
	}
}

func TestAllowedPortsWhitelistAndExtraSources(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AllowedPorts = []int{5173}
	cfg.AllowedSources = []string{"203.0.113.10/32", "198.51.100.8"}
	eng := NewEngine(cfg, nil)

	lan := net.ParseIP("10.0.0.8")
	if !eng.IsPortAllowedFrom("127.0.0.1", 5173, lan) {
		t.Fatal("LAN peer should use an allow-listed port")
	}
	if eng.IsPortAllowedFrom("127.0.0.1", 3000, lan) {
		t.Fatal("LAN peer must not use a port outside allowed_ports")
	}

	extra := net.ParseIP("203.0.113.10")
	if !eng.IsSourceAllowed(extra) {
		t.Fatal("allowed_sources CIDR must permit the extra public peer")
	}
	if !eng.IsPortAllowedFrom("127.0.0.1", 5173, extra) {
		t.Fatal("extra allowed source should forward an allow-listed port")
	}
	if eng.IsPortAllowedFrom("127.0.0.1", 3000, extra) {
		t.Fatal("extra allowed source must still honor allowed_ports")
	}
	if eng.IsSourceAllowed(net.ParseIP("203.0.113.11")) {
		t.Fatal("adjacent public IP must stay denied")
	}

	bare := net.ParseIP("198.51.100.8")
	if !eng.IsSourceAllowed(bare) {
		t.Fatal("bare IP in allowed_sources must be treated as /32")
	}
}

func TestAllowLANSourcesFalseRequiresExplicitCIDR(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AllowLANSources = boolPtr(false)
	cfg.AllowedSources = []string{"203.0.113.5/32"}
	eng := NewEngine(cfg, nil)

	if !eng.IsSourceAllowed(net.IPv4(127, 0, 0, 1)) {
		t.Fatal("loopback remains allowed when LAN default is off")
	}
	if eng.IsSourceAllowed(net.ParseIP("192.168.0.10")) {
		t.Fatal("RFC1918 must be denied when allow_lan_sources is false")
	}
	if !eng.IsSourceAllowed(net.ParseIP("203.0.113.5")) {
		t.Fatal("explicit allowed_sources must still work")
	}
}

func TestAllowAllLocalPortsStillRequiresAllowedSource(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AllowAllLocalPorts = true
	eng := NewEngine(cfg, nil)
	if !eng.IsPortAllowedFrom("127.0.0.1", 1, net.ParseIP("10.0.0.1")) {
		t.Fatal("allow_all_local_ports should permit any loopback port for LAN")
	}
	if eng.IsPortAllowedFrom("127.0.0.1", 1, net.ParseIP("9.9.9.9")) {
		t.Fatal("allow_all_local_ports must not admit public-internet sources")
	}
}

func TestLoadFileAllowedSourcesAndLANDefault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	body := []byte(`
allow_lan_sources: true
allowed_sources:
  - "203.0.113.10/32"
allowed_ports:
  - 8080
`)
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(cfg, nil)
	if !eng.IsSourceAllowed(net.ParseIP("10.1.2.3")) {
		t.Fatal("omitting a deny should keep the LAN default")
	}
	if !eng.IsPortAllowedFrom("127.0.0.1", 8080, net.ParseIP("203.0.113.10")) {
		t.Fatal("yaml allowed_sources + allowed_ports should work together")
	}
	if eng.IsPortAllowedFrom("127.0.0.1", 5173, net.ParseIP("10.1.2.3")) {
		t.Fatal("yaml allowed_ports is a whitelist")
	}

	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("allowed_sources: [\"not-an-ip\"]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(bad); err == nil {
		t.Fatal("expected invalid allowed_sources to fail LoadFile")
	}
}

func TestParseSourceCIDR(t *testing.T) {
	n, err := ParseSourceCIDR("10.8.0.0/24")
	if err != nil || !n.Contains(net.ParseIP("10.8.0.9")) || n.Contains(net.ParseIP("10.8.1.1")) {
		t.Fatalf("cidr: n=%v err=%v", n, err)
	}
	n, err = ParseSourceCIDR("2001:db8::1")
	if err != nil || !n.Contains(net.ParseIP("2001:db8::1")) {
		t.Fatalf("bare v6: n=%v err=%v", n, err)
	}
	if _, err := ParseSourceCIDR("bogus"); err == nil {
		t.Fatal("expected bogus spec to fail")
	}
}

func TestIPFromRemoteAddr(t *testing.T) {
	if got := IPFromRemoteAddr("10.0.0.5:4444"); !got.Equal(net.ParseIP("10.0.0.5")) {
		t.Fatalf("v4: got %v", got)
	}
	if got := IPFromRemoteAddr("[fd00::1]:8765"); !got.Equal(net.ParseIP("fd00::1")) {
		t.Fatalf("v6: got %v", got)
	}
	if got := IPFromRemoteAddr("[fe80::1%eth0]:8765"); !got.Equal(net.ParseIP("fe80::1")) {
		t.Fatalf("v6 zone: got %v", got)
	}
	if IPFromRemoteAddr("") != nil {
		t.Fatal("empty remote addr")
	}
}

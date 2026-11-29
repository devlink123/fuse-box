package policy

import (
	"fmt"
	"net"
	"strings"
)

// cgNATPrefix is 100.64.0.0/10 (RFC 6598). The project uses this range for
// overlay examples (Tailscale and some CGNAT VPN setups). WireGuard and
// ZeroTier typically fall under RFC1918 or IPv6 ULA, which net.IP.IsPrivate
// already covers.
var cgNATPrefix = net.IPNet{
	IP:   net.IPv4(100, 64, 0, 0),
	Mask: net.CIDRMask(10, 32),
}

func boolPtr(v bool) *bool { return &v }

func lanSourcesEnabled(v *bool) bool {
	if v == nil {
		return true
	}
	return *v
}

// IsPrivateLAN reports whether ip is loopback, RFC1918, link-local, IPv6 ULA,
// or CGNAT/overlay 100.64.0.0/10. Public internet addresses return false.
func IsPrivateLAN(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		return cgNATPrefix.Contains(ip4)
	}
	return false
}

// IPFromRemoteAddr parses a net.Conn/http.Request RemoteAddr ("IP:port" or
// "[IPv6]:port") into an IP. X-Forwarded-For is intentionally ignored.
func IPFromRemoteAddr(remoteAddr string) net.IP {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if remoteAddr == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	return net.ParseIP(host)
}

// ParseSourceCIDR accepts a CIDR ("10.8.0.0/24") or a single IP ("10.8.0.2").
func ParseSourceCIDR(spec string) (*net.IPNet, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("empty source spec")
	}
	if _, n, err := net.ParseCIDR(spec); err == nil {
		return n, nil
	}
	ip := net.ParseIP(spec)
	if ip == nil {
		return nil, fmt.Errorf("invalid source CIDR or IP %q", spec)
	}
	if ip4 := ip.To4(); ip4 != nil {
		return &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)}, nil
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}, nil
}

func parseSourceList(specs []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(specs))
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		n, err := ParseSourceCIDR(spec)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

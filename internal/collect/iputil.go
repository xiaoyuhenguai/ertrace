package collect

import (
	"net"
	"net/netip"
	"strings"
)

// NormalizeIP unwraps IPv4-mapped IPv6 and strips zone, port and brackets, so
// "::ffff:1.2.3.4", "[1.2.3.4]:5" and "1.2.3.4" all compare equal.
func NormalizeIP(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '%'); i >= 0 { // zone id
		s = s[:i]
	}
	if strings.HasPrefix(s, "[") {
		if i := strings.LastIndex(s, "]"); i > 0 {
			s = s[1:i]
		}
	} else if strings.Count(s, ":") == 1 { // host:port
		if i := strings.LastIndexByte(s, ':'); i > 0 {
			s = s[:i]
		}
	}
	if strings.HasPrefix(strings.ToLower(s), "::ffff:") && strings.Count(s, ":") == 3 && !strings.Contains(s[7:], ":") {
		s = s[7:]
	}
	return s
}

// ParseIP normalizes and parses an address string; nil means "not an IP".
func ParseIP(s string) net.IP {
	s = NormalizeIP(s)
	if s == "" || len(s) > 45 {
		return nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return nil
	}
	return net.IP(a.Unmap().AsSlice())
}

// IsPrivateIP reports addresses that cannot be internet sources: loopback,
// RFC1918, link-local, unique-local, multicast, unspecified and CGNAT.
func IsPrivateIP(ip net.IP) bool {
	return ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() || cgnat.Contains(ip)
}

var cgnat = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("100.64.0.0/10")
	return n
}()

// IsExternalIPStr is ParseIP + IsPrivateIP for a raw string from a log.
func IsExternalIPStr(s string) bool {
	ip := ParseIP(s)
	return ip != nil && !IsPrivateIP(ip)
}

// IsAdminName reports privileged account names, with or without a domain prefix.
func IsAdminName(user string) bool {
	u := strings.ToLower(user)
	if i := strings.LastIndexAny(u, `\/`); i >= 0 {
		u = u[i+1:]
	}
	switch u {
	case "root", "administrator", "admin", "administartor", "adm1n":
		return true
	}
	return false
}

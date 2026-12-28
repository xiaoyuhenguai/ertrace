package collect

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// ParseProcNetLine parses one data row of /proc/net/tcp, tcp6, udp or udp6.
// It returns ok=false for the header line and anything it cannot read.
func ParseProcNetLine(line string) (local, remote string, state, uid int, inode string, ok bool) {
	f := strings.Fields(line)
	if len(f) < 10 {
		return "", "", 0, 0, "", false
	}
	if _, err := strconv.Atoi(strings.TrimSuffix(f[0], ":")); err != nil {
		return "", "", 0, 0, "", false // header
	}
	lip, lport, ok1 := parseHexSock(f[1])
	rip, rport, ok2 := parseHexSock(f[2])
	if !ok1 || !ok2 {
		return "", "", 0, 0, "", false
	}
	sv, _ := strconv.ParseUint(f[3], 16, 32) // state column is hex
	state = int(sv)
	uid, _ = strconv.Atoi(f[7])
	inode = f[9]
	return sockStr(lip, lport), sockStr(rip, rport), state, uid, inode, true
}

// parseHexSock decodes the little-endian hex address:port notation.
func parseHexSock(s string) (netip.Addr, int, bool) {
	i := strings.IndexByte(s, ':')
	if i <= 0 || i+5 != len(s) {
		return netip.Addr{}, 0, false
	}
	rb, err := hex.DecodeString(s[:i])
	if err != nil || len(rb) != 4 && len(rb) != 16 {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.ParseUint(s[i+1:], 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	var ip netip.Addr
	if len(rb) == 4 {
		ip = netip.AddrFrom4([4]byte{rb[3], rb[2], rb[1], rb[0]})
	} else {
		var a [16]byte
		for j := 0; j < 4; j++ {
			a[j*4], a[j*4+1], a[j*4+2], a[j*4+3] = rb[j*4+3], rb[j*4+2], rb[j*4+1], rb[j*4+0]
		}
		ip = netip.AddrFrom16(a).Unmap()
	}
	return ip, int(port), true
}

func sockStr(ip netip.Addr, port int) string {
	s := ip.String()
	if ip.Is6() && !ip.Is4() {
		return "[" + s + "]:" + strconv.Itoa(port)
	}
	return fmt.Sprintf("%s:%d", s, port)
}

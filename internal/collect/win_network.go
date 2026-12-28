//go:build windows

package collect

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

var (
	iphlpapi                = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = iphlpapi.NewProc("GetExtendedUdpTable")
	procGetIpNetTable       = iphlpapi.NewProc("GetIpNetTable")
	procMultiByteToWideChar = kernel32.NewProc("MultiByteToWideChar")
)

const (
	afInet4     = 2
	afInet6     = 23
	tcpOwnerAll = 8
	udpOwnerAll = 1
)

// ipv4 returns a dotted address from a little-endian DWORD.
func ipv4(dw uint32) string {
	return net.IPv4(byte(dw), byte(dw>>8), byte(dw>>16), byte(dw>>24)).String()
}

// portBE extracts the port stored in network order in the low half of a DWORD.
func portBE(dw uint32) int {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], dw)
	return int(b[0])<<8 | int(b[1])
}

// tcpRowOwnerModule / udpRowOwnerModule mirror the Win32 structs (x64 layout
// is identical: all fixed 4/8-byte fields).
type tcpRowOwnerModule struct {
	State, LocalAddr, LocalPort, RemoteAddr, RemotePort, PID uint32
	CreateTime                                               int64
	Owner                                                    [4]uint32
	Hash                                                     [16]byte
}

type udpRowOwnerModule struct {
	LocalAddr, LocalPort, PID uint32
	CreateTime                int64
	Owner                     [4]uint32
	Hash                      [16]byte
}

func ownerString(owner [4]uint32) string {
	b := make([]byte, 16)
	for i, v := range owner {
		binary.LittleEndian.PutUint32(b[i*4:], v)
	}
	if s := strings.TrimRight(string(b), "\x00"); s != "" && isPrintable(s) {
		return s
	}
	return ""
}

func isPrintable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}

// queryExtendedTable runs a GetExtended*Table call with grow-retry.
func queryExtendedTable(fam int, class int, fn *syscall.LazyProc) ([]byte, error) {
	var size uint32
	fn.Call(uintptr(unsafe.Pointer(nil)), uintptr(unsafe.Pointer(&size)), 0, uintptr(fam), uintptr(class), 0)
	if size == 0 || size > 64<<20 {
		return nil, fmt.Errorf("表大小异常 %d", size)
	}
	buf := make([]byte, size)
	r, _, _ := fn.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(fam), uintptr(class), 0)
	if r != 0 {
		return nil, syscall.Errno(r)
	}
	return buf[:size], nil
}

func (n *Network) collectSockets() []Finding {
	var findings []Finding
	// TCP
	if buf, err := queryExtendedTable(afInet4, tcpOwnerAll, procGetExtendedTcpTable); err == nil {
		if len(buf) >= 8 {
			num := binary.LittleEndian.Uint32(buf)
			for i := uint32(0); i < num; i++ {
				off := 4 + uintptr(i)*unsafe.Sizeof(tcpRowOwnerModule{})
				if off+unsafe.Sizeof(tcpRowOwnerModule{}) > uintptr(len(buf)) {
					break
				}
				row := (*tcpRowOwnerModule)(unsafe.Pointer(&buf[off]))
				c := Conn{
					Proto: "tcp4", State: tcpState(row.State),
					Local:  fmt.Sprintf("%s:%d", ipv4(row.LocalAddr), portBE(row.LocalPort)),
					Remote: fmt.Sprintf("%s:%d", ipv4(row.RemoteAddr), portBE(row.RemotePort)),
					PID:    int(row.PID),
				}
				if strings.HasSuffix(c.Local, ":0") && c.State == "listen" {
					continue
				}
				n.Connections = append(n.Connections, c)
			}
		}
	}
	// UDP
	if buf, err := queryExtendedTable(afInet4, udpOwnerAll, procGetExtendedUdpTable); err == nil && len(buf) >= 8 {
		num := binary.LittleEndian.Uint32(buf)
		for i := uint32(0); i < num; i++ {
			off := 4 + uintptr(i)*unsafe.Sizeof(udpRowOwnerModule{})
			if off+unsafe.Sizeof(udpRowOwnerModule{}) > uintptr(len(buf)) {
				break
			}
			row := (*udpRowOwnerModule)(unsafe.Pointer(&buf[off]))
			n.Listeners = append(n.Listeners, Conn{
				Proto: "udp4", State: "listen",
				Local: fmt.Sprintf("%s:%d", ipv4(row.LocalAddr), portBE(row.LocalPort)),
				PID:   int(row.PID),
			})
		}
	}
	return findings
}

func tcpState(s uint32) string {
	names := map[uint32]string{1: "established", 2: "syn_sent", 3: "syn_recv", 4: "fin_wait1", 5: "fin_wait2", 6: "time_wait", 7: "close", 8: "close_wait", 9: "last_ack", 10: "listen", 11: "closing"}
	return names[s]
}

// collectDNSCache snapshots the system resolver cache through
// "ipconfig /displaydns". The native DnsGetCacheDataTable is undocumented and
// its entry layout is unstable, so the documented tool is the safer interface.
func (n *Network) collectDNSCache(c *Ctx) {
	seen := map[string]int{}
	_ = RunStream(c, SystemTool("ipconfig.exe"), []string{"/displaydns"}, func(line []byte) error {
		key, val := iniLine(decodeOEM(line))
		switch {
		case key == "":
		case isDNSSection(key):
			n.DNSCache = append(n.DNSCache, DNSRec{Name: strings.TrimSuffix(val, "."), Count: seen[val] + 1})
			if len(n.DNSCache) >= 4000 {
				return errStopWalk
			}
		case strings.Contains(key, "记录类型") || strings.EqualFold(key, "Record Type"):
			if len(n.DNSCache) > 0 {
				n.DNSCache[len(n.DNSCache)-1].Type = dnsTypeName(val)
			}
		}
		return nil
	})
}

// iniLine splits "key . . . : value" into a trimmed key and value.
func iniLine(s string) (string, string) {
	i := strings.IndexByte(s, ':')
	if i <= 0 {
		return "", ""
	}
	key := strings.TrimRight(s[:i], " .")
	return strings.TrimSpace(key), strings.TrimSpace(s[i+1:])
}

// isDNSSection recognises the record-name line in English and Chinese output.
func isDNSSection(key string) bool {
	return strings.Contains(key, "记录名称") || strings.EqualFold(key, "Record Name")
}

func dnsTypeName(v string) string {
	switch v {
	case "1":
		return "A"
	case "28":
		return "AAAA"
	case "5":
		return "CNAME"
	case "12":
		return "PTR"
	case "16":
		return "TXT"
	case "33":
		return "SRV"
	case "6":
		return "SOA"
	case "15":
		return "MX"
	}
	return v
}

// decodeOEM converts console output in the system OEM code page to UTF-8.
func decodeOEM(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if utf8.Valid(b) {
		return string(b)
	}
	n, _, _ := procMultiByteToWideChar.Call(1 /*CP_OEMCP*/, 0, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0, 0)
	if n == 0 {
		return string(b)
	}
	buf := make([]uint16, n)
	procMultiByteToWideChar.Call(1, 0, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), uintptr(unsafe.Pointer(&buf[0])), uintptr(n))
	return syscall.UTF16ToString(buf)
}

// collectARP snapshots the neighbor table.
func (n *Network) collectARP(max int) {
	type mibIpnetRow struct {
		Index, PhysLen, Addr uint32
		Phys                 [8]byte
		Type                 uint32
	}
	var size uint32
	procGetIpNetTable.Call(uintptr(unsafe.Pointer(nil)), uintptr(unsafe.Pointer(&size)), 0)
	if size == 0 || size > 1<<20 {
		return
	}
	buf := make([]byte, size)
	if r, _, _ := procGetIpNetTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0); r != 0 {
		return
	}
	if len(buf) < 8 {
		return
	}
	num := binary.LittleEndian.Uint32(buf[4:])
	for i := uint32(0); i < num && i < uint32(max); i++ {
		off := 8 + uintptr(i)*unsafe.Sizeof(mibIpnetRow{})
		if off+unsafe.Sizeof(mibIpnetRow{}) > uintptr(len(buf)) {
			break
		}
		row := (*mibIpnetRow)(unsafe.Pointer(&buf[off]))
		if row.PhysLen == 0 || row.PhysLen > 8 {
			continue
		}
		mac := make([]string, row.PhysLen)
		for j := uint32(0); j < row.PhysLen; j++ {
			mac[j] = fmt.Sprintf("%02x", row.Phys[j])
		}
		n.ARP = append(n.ARP, ARPRec{IP: ipv4(row.Addr), MAC: strings.Join(mac, "-"), State: arpState(row.Type)})
	}
}

func arpState(t uint32) string {
	switch t {
	case 3:
		return "dynamic"
	case 4:
		return "static"
	case 2:
		return "invalid"
	}
	return "other"
}

// CollectNetwork gathers live network state and derives findings from
// suspicious listening/external endpoints.
func CollectNetwork(c *Ctx) (*Result, error) {
	n := &Network{}
	list, err := net.Interfaces()
	if err == nil {
		for _, ifc := range list {
			addrs, _ := ifc.Addrs()
			ips := make([]string, 0, len(addrs))
			for _, a := range addrs {
				ips = append(ips, a.String())
			}
			n.Interfaces = append(n.Interfaces, fmt.Sprintf("%s idx=%d mtu=%d %s", ifc.Name, ifc.Index, ifc.MTU, strings.Join(ips, ",")))
		}
	}
	n.collectSockets()
	n.collectDNSCache(c)
	n.collectARP(1000)
	n.DNSServers = dnsServers()
	n.Hosts = hostsFile()
	n.Shares = lanmanShares()
	n.RDP = rdpConfig()
	if p, ok := proxyForCurrentUser(); ok {
		n.Proxy = p
	}
	return ModuleResult("network", "network.json", n, networkFindings(n)), nil
}

// dnsServers reads static and DHCP-assigned resolvers from the TCP/IP keys.
func dnsServers() []string {
	var out []string
	if k, err := openRegKey(`HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`); err == nil {
		for _, name := range []string{"NameServer", "DhcpNameServer"} {
			if v, ok := k.Get(name); ok {
				for _, s := range strings.Fields(v.Str()) {
					out = append(out, s)
				}
			}
		}
		k.Close()
	}
	if k, err := openRegKey(`HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`); err == nil {
		for _, sub := range k.Subkeys(64) {
			sk, err := openRegKey(`HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\` + sub)
			if err != nil {
				continue
			}
			for _, name := range []string{"NameServer", "DhcpNameServer"} {
				if v, ok := sk.Get(name); ok {
					for _, s := range strings.Fields(v.Str()) {
						out = append(out, s)
					}
				}
			}
			sk.Close()
		}
		k.Close()
	}
	return Uniq(out, 16)
}

// lanmanShares lists configured SMB shares (name = path).
func lanmanShares() []string {
	var out []string
	k, err := openRegKey(`HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`)
	if err != nil {
		return out
	}
	defer k.Close()
	for _, v := range k.Values(200) {
		if fields := strings.Fields(v.Str()); len(fields) > 1 {
			out = append(out, v.Name+" = "+fields[0])
		} else {
			out = append(out, v.Name)
		}
	}
	return out
}

func rdpConfig() map[string]string {
	out := map[string]string{}
	if v, ok := RegValueText(`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections"); ok {
		out["enabled"] = fmt.Sprint(v == "0")
	}
	if v, ok := RegValueText(`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "PortNumber"); ok {
		out["port"] = v
	}
	if v, ok := RegValueText(`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication"); ok {
		out["nla"] = fmt.Sprint(v != "0")
	}
	return out
}

func proxyForCurrentUser() (string, bool) {
	k, err := openRegKey(`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`)
	if err != nil {
		return "", false
	}
	defer k.Close()
	on, _ := k.Get("ProxyEnable")
	srv, _ := k.Get("ProxyServer")
	pac, _ := k.Get("AutoConfigURL")
	if on.Dword() == 1 {
		return srv.Str(), true
	}
	if pac.Str() != "" {
		return "pac:" + pac.Str(), true
	}
	return "", false
}

func hostsFile() []string {
	out := []string{}
	b, err := ReadFileCap(SystemRoot()+`\System32\drivers\etc\hosts`, 256<<10)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(out) < 200 {
			out = append(out, Clip(line, 200))
		}
	}
	return out
}

// networkFindings flags management ports exposed on every interface. Plain
// outbound connections are not findings: on a desktop nearly every application
// has one. The rule engine scores connections separately, by the reputation of
// the process that owns them.
func networkFindings(n *Network) []Finding {
	var out []Finding
	seen := map[string]bool{}
	for _, c := range n.Listeners {
		host, port, ok := splitHostPort(c.Local)
		if !ok || seen[host+":"+port] {
			continue
		}
		seen[host+":"+port] = true
		if host != "0.0.0.0" && host != "::" {
			continue
		}
		name, sev := remoteAdminService(port)
		if name == "" {
			continue
		}
		out = append(out, Finding{
			Category: CatEnvironment, Title: "管理端口对外监听: " + name,
			Severity: sev, Confidence: ConfHigh,
			Detail:   fmt.Sprintf("%s 监听 %s，pid=%d %s", name, c.Local, c.PID, c.Proc),
			Subjects: []string{fmt.Sprintf("port:%s pid:%d", port, c.PID)},
		})
	}
	return out
}

// remoteAdminService names ports that let a remote party run code or read files.
func remoteAdminService(port string) (string, Severity) {
	switch port {
	case "3389":
		return "远程桌面(RDP)", SevLow
	case "5985", "5986":
		return "WinRM 远程管理", SevMedium
	case "22":
		return "SSH", SevLow
	case "445":
		return "SMB 文件共享", SevMedium
	case "135":
		return "RPC", SevLow
	case "5900":
		return "VNC", SevMedium
	case "4899":
		return "Radmin", SevHigh
	}
	return "", SevInfo
}

func splitHostPort(s string) (string, string, bool) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return s, "", false
	}
	return strings.Trim(s[:i], "[]"), s[i+1:], true
}

func protoPID(c Conn) string {
	if c.Proc != "" {
		return fmt.Sprintf("%s(pid=%d %s)", c.Proto, c.PID, c.Proc)
	}
	return fmt.Sprintf("%s(pid=%d)", c.Proto, c.PID)
}

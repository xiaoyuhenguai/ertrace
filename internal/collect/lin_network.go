//go:build linux

package collect

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// tcpStates maps /proc/net/tcp state codes onto names; the others are
// transient and not worth listing.
var tcpStates = map[int]string{0x01: "established", 0x02: "syn_sent", 0x08: "close_wait"}

type sockOwner struct {
	pid       int
	name, exe string
}

// CollectNetwork reads the kernel's socket tables and maps each socket back
// to the process that holds it. Only the tables are read; nothing is probed.
func CollectNetwork(c *Ctx) (*Result, error) {
	n := &Network{Extra: map[string]any{}}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagUp == 0 || len(n.Interfaces) >= 16 {
				continue
			}
			var ips []string
			if addrs, err := ifc.Addrs(); err == nil {
				for _, a := range addrs {
					if len(ips) < 4 {
						ips = append(ips, a.String())
					}
				}
			}
			line := ifc.Name
			if len(ifc.HardwareAddr) == 6 {
				line += " " + ifc.HardwareAddr.String()
			}
			if len(ips) > 0 {
				line += " " + strings.Join(ips, " ")
			}
			n.Interfaces = append(n.Interfaces, line)
		}
	}

	// The socket tables come first: they are one cheap read each, while the
	// owner map below can spend its deadline. Reading them afterwards would
	// leave an empty list on a busy host with no word of why.
	//
	// pending records an index into Listeners (list=true) or Connections:
	// appending may reallocate the slice, so pointers into it would dangle.
	type ownedConn struct {
		list  bool
		idx   int
		inode string
	}
	var pending []ownedConn
	tableErr := error(nil)
	for _, t := range []struct{ file, proto string }{{"tcp", "tcp"}, {"tcp6", "tcp6"}, {"udp", "udp"}, {"udp6", "udp6"}} {
		text := string(procRead("/proc/net/"+t.file, 8<<20))
		if err := ForEachLine(c, strings.NewReader(text), func(line []byte) error {
			local, remote, state, _, inode, ok := ParseProcNetLine(string(line))
			if !ok {
				return nil
			}
			conn := Conn{Proto: t.proto, Local: local}
			unspecified := strings.HasSuffix(remote, ":0") && (strings.HasPrefix(remote, "0.0.0.0:") || remote == "[::]:0")
			switch {
			case strings.HasPrefix(t.proto, "udp"):
				conn.State = "listen"
				if unspecified {
					remote = ""
				} else {
					conn.State = "connected"
				}
				conn.Remote = remote
				if len(n.Listeners) < 2000 {
					n.Listeners = append(n.Listeners, conn)
					pending = append(pending, ownedConn{true, len(n.Listeners) - 1, inode})
				}
			case state == 0x0A:
				conn.State = "listen"
				if len(n.Listeners) < 2000 {
					n.Listeners = append(n.Listeners, conn)
					pending = append(pending, ownedConn{true, len(n.Listeners) - 1, inode})
				}
			case tcpStates[state] != "":
				conn.Remote, conn.State = remote, tcpStates[state]
				if len(n.Connections) < 5000 {
					n.Connections = append(n.Connections, conn)
					pending = append(pending, ownedConn{false, len(n.Connections) - 1, inode})
				}
			}
			return nil
		}); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			tableErr = err
		}
	}
	owners := socketOwners(c)
	for _, pc := range pending {
		if o, found := owners[pc.inode]; found {
			// The listener index and the connection index come from different
			// slices: index the right slice directly instead of taking an
			// address into Connections before the branch swaps it (a listener
			// index can be past the end of Connections and panics).
			if pc.list {
				dst := &n.Listeners[pc.idx]
				dst.PID, dst.Proc, dst.Exe = o.pid, o.name, o.exe
				continue
			}
			dst := &n.Connections[pc.idx]
			dst.PID, dst.Proc, dst.Exe = o.pid, o.name, o.exe
		}
	}
	if tableErr != nil {
		c.Skip("套接字表", ErrText(tableErr))
	}
	// Listening sockets of well-known services first, then by port number.
	sort.SliceStable(n.Listeners, func(i, j int) bool { return n.Listeners[i].Local < n.Listeners[j].Local })
	sort.SliceStable(n.Connections, func(i, j int) bool {
		ei, ej := IsExternalIPStr(hostOf(n.Connections[i].Remote)), IsExternalIPStr(hostOf(n.Connections[j].Remote))
		return ei && !ej || ei == ej && n.Connections[i].PID < n.Connections[j].PID
	})

	// Name resolution, as the host itself does it.
	for _, line := range linesOf(textFile("/etc/resolv.conf", 65536)) {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "nameserver":
			n.DNSServers = AppendBounded(n.DNSServers, f[1], 8)
		case "search", "domain":
			n.Extra["dns_"+f[0]] = strings.Join(f[1:], " ")
		case "options":
			n.Extra["dns_options"] = strings.Join(f[1:], " ")
		}
	}
	for _, line := range linesOf(textFile("/etc/hosts", 1<<20)) {
		if line = strings.TrimSpace(line); line != "" && line[0] != '#' && len(n.Hosts) < 150 {
			n.Hosts = append(n.Hosts, Clip(line, 200))
		}
	}
	for _, line := range linesOf(textFile("/etc/nsswitch.conf", 65536)) {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "hosts" {
			n.Extra["nsswitch_hosts"] = strings.Join(f[1:], " ")
		}
	}
	for _, line := range linesOf(textFile("/proc/net/arp", 262144)) {
		f := strings.Fields(line)
		if len(f) >= 6 && f[0] != "IP" && len(n.ARP) < 500 {
			n.ARP = append(n.ARP, ARPRec{IP: NormalizeIP(f[0]), MAC: f[3], State: f[2], Iface: f[5]})
		}
	}
	for _, line := range linesOf(textFile("/proc/net/route", 262144)) {
		f := strings.Fields(line)
		if len(f) >= 8 && f[1] == "00000000" {
			n.Extra["default_route"] = "via " + hexIPv4(f[2]) + " dev " + f[0]
			break
		}
	}

	n.Proxy = linuxProxy(c)
	for _, f := range []string{"/etc/exports", "/etc/samba/smb.conf"} {
		for _, line := range linesOf(string(procRead(f, 262144))) {
			line = strings.TrimSpace(line)
			switch {
			case line == "" || line[0] == '#':
			case f == "/etc/exports":
				n.Shares = AppendBounded(n.Shares, Clip(line, 160), 40)
			case strings.HasPrefix(line, "[") && !strings.Contains(strings.ToLower(line), "global") &&
				!strings.Contains(strings.ToLower(line), "printers") && !strings.Contains(strings.ToLower(line), "print$"):
				n.Shares = AppendBounded(n.Shares, "smb "+line, 40)
			}
		}
	}
	n.Extra["ssh_port"] = sshdPorts()
	return ModuleResult("network", "network.json", n, networkFindings(n)), nil
}

// sshdPorts names the ports sshd_config and its drop-ins set; 22 when none.
func sshdPorts() string {
	if ports := sshdConfig().Port; len(ports) > 0 {
		return strings.Join(ports, ",")
	}
	return "22"
}

func hostOf(addr string) string {
	if i := strings.LastIndexByte(addr, ':'); i >= 0 {
		return strings.Trim(addr[:i], "[]")
	}
	return addr
}

// hexIPv4 renders the little-endian hex address of /proc/net/route.
func hexIPv4(s string) string {
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return s
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], uint32(v))
	return net.IP(b[:]).String()
}

// linuxProxy collects the system-wide proxy settings.
func linuxProxy(c *Ctx) string {
	var parts []string
	for _, f := range []string{"/etc/environment", "/etc/profile.d/proxy.sh", "/etc/apt/apt.conf"} {
		for _, line := range linesOf(string(procRead(f, 262144))) {
			if t := strings.TrimSpace(line); (strings.Contains(strings.ToLower(t), "_proxy=") || strings.Contains(t, "Proxy")) && t[0] != '#' {
				parts = AppendBounded(parts, filepath.Base(f)+": "+Clip(t, 120), 6)
			}
		}
	}
	if names, _ := filepath.Glob("/etc/apt/apt.conf.d/*proxy*"); len(names) > 0 {
		for _, name := range names {
			parts = AppendBounded(parts, "apt: "+filepath.Base(name), 6)
		}
	}
	for _, k := range []string{"http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		if v := os.Getenv(k); v != "" {
			parts = AppendBounded(parts, strings.ToLower(k)+"="+Redact(v), 6)
		}
	}
	return strings.Join(parts, "; ")
}

// networkFindings flags listeners and connections owned by a program that
// runs from a scratch or hidden directory: the rule engine sees the same
// process, but these give the report a port to look at. /run/user is left out
// (a user session's own runtime directory), so scratchDir rather than
// TempLinuxPath is the test.
func networkFindings(n *Network) []Finding {
	var fs []Finding
	add := func(title, detail string, IPs []string) {
		fs = append(fs, Finding{Module: "network", Category: CatC2, Title: title, Detail: detail,
			Severity: SevMedium, Confidence: ConfMedium, Score: 45, IPs: IPs})
	}
	for _, l := range n.Listeners {
		if l.Exe == "" || !(scratchDir(l.Exe) || HiddenLinuxPath(l.Exe)) {
			continue
		}
		if len(fs) < 100 {
			add("可疑监听端口", fmt.Sprintf("%s 监听 %s，程序位于 %s（pid %d %s）", l.Proto, l.Local, l.Exe, l.PID, l.Proc), nil)
		}
	}
	for _, c := range n.Connections {
		host := hostOf(c.Remote)
		if c.Exe == "" || !IsExternalIPStr(host) || !(scratchDir(c.Exe) || HiddenLinuxPath(c.Exe)) {
			continue
		}
		if len(fs) < 200 {
			add("临时/隐藏目录中的进程对外连接", fmt.Sprintf("%s 连接 %s（状态 %s），程序 %s（pid %d %s）", c.Proto, c.Remote, c.State, c.Exe, c.PID, c.Proc), []string{host})
		}
	}
	return fs
}

// socketOwners maps socket inodes to the process holding them by reading the
// fd links of every process. Without root only the collector's own processes
// are readable; the others stay anonymous, which is recorded.
func socketOwners(c *Ctx) map[string]sockOwner {
	owners := map[string]sockOwner{}
	deadline := time.Now().Add(20 * time.Second)
	pids := procPIDs()
	for i, pid := range pids {
		if i%32 == 0 && (c.Err() != nil || time.Now().After(deadline)) {
			c.Skip("套接字归属", "读取 /proc/<pid>/fd 超时，部分连接无法对应到进程")
			break
		}
		if tg := tgidOf(pid); tg > 0 && tg != pid {
			continue // a thread repeats its leader's fd table
		}
		f, err := os.Open(procPath(pid, "fd"))
		if err != nil {
			if i == 0 && os.IsPermission(err) && !c.Opts.Privileged {
				c.Skip("套接字归属", "非 root 无法读取其他用户进程的 /proc/<pid>/fd，连接与进程的对应关系不完整")
			}
			continue
		}
		var o sockOwner
		known := false
		for count := 0; count < 4096; count++ {
			names, rerr := f.Readdirnames(256)
			for _, name := range names {
				link := readLink(procPath(pid, "fd/"+name))
				if !strings.HasPrefix(link, "socket:[") {
					continue
				}
				if !known {
					o = sockOwner{pid: pid, name: textFile(procPath(pid, "comm"), 64), exe: strings.TrimSuffix(readLink(procPath(pid, "exe")), " (deleted)")}
					known = true
				}
				inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
				if len(owners) < 200000 {
					owners[inode] = o
				}
			}
			if rerr != nil {
				break
			}
		}
		f.Close()
	}
	return owners
}

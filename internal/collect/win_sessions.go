//go:build windows

package collect

import (
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

// Logon sessions through the Terminal Services API: who is logged on, whether
// over the console or RDP, and from which client address. A live intruder on
// a desktop shows up here before anywhere else.
var (
	wtsapi32             = syscall.NewLazyDLL("wtsapi32.dll")
	procWTSEnumerateSess = wtsapi32.NewProc("WTSEnumerateSessionsW")
	procWTSQuerySession  = wtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory    = wtsapi32.NewProc("WTSFreeMemory")
)

// WTS_INFO_CLASS values.
const (
	wtsUserName           = 5
	wtsDomainName         = 7
	wtsClientName         = 10
	wtsClientAddress      = 14
	wtsClientProtocolType = 16
)

// wtsSessionInfoW mirrors WTS_SESSION_INFOW.
type wtsSessionInfoW struct {
	ID         uint32
	_          uint32
	WinStation uintptr
	State      uint32
	_          uint32
}

var wtsStates = map[uint32]string{
	0: "active", 1: "connected", 2: "connect_query", 3: "shadow", 4: "disconnected",
	5: "idle", 6: "listen", 7: "reset", 8: "down", 9: "init",
}

// wtsQuery returns one session-information buffer, or nil when it is
// unavailable (a standard user cannot read other users' sessions).
func wtsQuery(id, class uint32) []byte {
	var buf uintptr
	var n uint32
	r, _, _ := procWTSQuerySession.Call(0 /*WTS_CURRENT_SERVER_HANDLE*/, uintptr(id), uintptr(class),
		uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == 0 || n == 0 || n > 1<<20 {
		return nil
	}
	defer procWTSFreeMemory.Call(buf)
	return append([]byte(nil), unsafe.Slice((*byte)(ptrFromUintptr(buf)), int(n))...)
}

func wtsString(b []byte) string { return Clip(u16Bytes(b), 256) }

// CollectSessions lists logon sessions with their client address.
func CollectSessions(c *Ctx) (*Result, error) {
	out := &Sessions{}
	var list uintptr
	var count uint32
	r, _, _ := procWTSEnumerateSess.Call(0, 0, 1, uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&count)))
	if r == 0 || list == 0 || count == 0 || count > 256 {
		c.Skip("登录会话", "WTSEnumerateSessions 未返回会话")
		return ModuleResult("sessions", "sessions.json", out, nil), nil
	}
	defer procWTSFreeMemory.Call(list)
	for _, si := range unsafe.Slice((*wtsSessionInfoW)(ptrFromUintptr(list)), int(count)) {
		s := Session{ID: int(si.ID), State: wtsStates[si.State], Protocol: "console"}
		if s.State == "" {
			s.State = fmt.Sprintf("state=%d", si.State)
		}
		if b := wtsQuery(si.ID, wtsClientProtocolType); len(b) >= 2 {
			switch *(*uint16)(unsafe.Pointer(&b[0])) {
			case 2:
				s.Protocol = "rdp"
			case 1:
				s.Protocol = "ica"
			}
		}
		if b := wtsQuery(si.ID, wtsClientAddress); len(b) >= 24 {
			switch *(*uint32)(unsafe.Pointer(&b[0])) {
			case 2: // AF_INET
				s.ClientIP = fmt.Sprintf("%d.%d.%d.%d", b[4], b[5], b[6], b[7])
			case 23: // AF_INET6
				ip := make(net.IP, net.IPv6len)
				copy(ip, b[4:20])
				s.ClientIP = ip.String()
			}
		}
		// Console sessions report a placeholder address; it means "no client".
		if s.Protocol != "rdp" || s.ClientIP == "0.0.0.0" || s.ClientIP == "255.255.255.255" {
			s.ClientIP = ""
		}
		s.ClientName = wtsString(wtsQuery(si.ID, wtsClientName))
		if dom, user := wtsString(wtsQuery(si.ID, wtsDomainName)), wtsString(wtsQuery(si.ID, wtsUserName)); user != "" {
			s.User = user
			if dom != "" {
				s.User = dom + `\` + user
			}
		}
		out.Items = append(out.Items, s)
	}
	return ModuleResult("sessions", "sessions.json", out, sessionFindings(out.Items)), nil
}

// sessionFindings states every live remote session; the rule engine scores
// its source address together with the log evidence.
func sessionFindings(items []Session) []Finding {
	var out []Finding
	for _, s := range items {
		if s.Protocol != "rdp" || s.ClientIP == "" || s.State == "disconnected" {
			continue
		}
		sev := SevLow
		if !IsPrivateIP(ParseIP(s.ClientIP)) {
			sev = SevMedium
		}
		out = append(out, Finding{
			Category: CatInitialAccess, Title: "当前 RDP 会话: " + s.User, Severity: sev, Confidence: ConfHigh,
			Detail:   fmt.Sprintf("账号 %s 正通过 RDP 登录(状态 %s)，客户端名 %s，来源地址 %s", s.User, s.State, s.ClientName, s.ClientIP),
			Subjects: []string{fmt.Sprintf("session:%d user:%s", s.ID, s.User)}, IPs: []string{s.ClientIP},
		})
	}
	return out
}

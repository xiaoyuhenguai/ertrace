//go:build windows

package collect

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	procGetTickCount64    = kernel32.NewProc("GetTickCount64")
	procGetComputerNameEx = kernel32.NewProc("GetComputerNameExW")
)

const winlogonKeyPath = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`

// computerName returns a ComputerNameDnsHostname(1)/DnsDomain(2) value.
func computerName(kind uintptr) string {
	var size uint32 = 256
	buf := make([]uint16, size)
	r, _, _ := procGetComputerNameEx.Call(kind, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

// BootTime is derived from the system's monotonic tick count.
func BootTime() time.Time {
	ms, _, _ := procGetTickCount64.Call()
	if ms == 0 {
		return time.Time{}
	}
	return time.Now().Add(-time.Duration(ms) * time.Millisecond)
}

var reKB = regexp.MustCompile(`(?i)KB(\d+)`)

// CollectSystem gathers host facts and security configuration. Its map feeds
// the report header and the AI's environment context.
func CollectSystem(c *Ctx) (*Result, error) {
	m := map[string]any{}
	var fs []Finding
	add := func(cat, title, detail string, sev Severity, conf Confidence) {
		fs = append(fs, Finding{Module: "system", Category: cat, Title: title, Detail: detail,
			Severity: sev, Confidence: conf, Score: sev.Rank() * 20})
	}

	if v, ok := RegValueText(winlogonKeyPath, "ProductName"); ok {
		m["product"] = v
	}
	if v, ok := RegValueText(winlogonKeyPath, "DisplayVersion"); ok {
		m["display_version"] = v
	}
	if v, ok := RegValueText(winlogonKeyPath, "InstallationType"); ok {
		m["installation_type"] = v
	}
	if k, err := openRegKey(winlogonKeyPath); err == nil {
		if v, ok := k.Get("UBR"); ok {
			m["ubr"] = v.Dword()
		}
		if v, ok := k.Get("InstallDate"); ok && v.Dword() > 0 {
			m["install_date"] = time.Unix(int64(v.Dword()), 0).Format(time.RFC3339)
		}
		k.Close()
	}
	if bt := BootTime(); !bt.IsZero() {
		m["boot_time"] = bt.Format(time.RFC3339)
	}
	if d := computerName(2); d != "" {
		m["domain"] = d
	}

	// UAC
	pol := `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	if v, ok := RegValueText(pol, "EnableLUA"); ok && v == "0" {
		add(CatDefenseEvasion, "UAC 已被关闭", "注册表 EnableLUA=0，任意账号的提权操作都不再经过确认", SevHigh, ConfHigh)
	}
	if v, ok := RegValueText(pol, "ConsentPromptBehaviorAdmin"); ok && v == "0" {
		add(CatEnvironment, "UAC 管理员静默提权", "ConsentPromptBehaviorAdmin=0，管理员权限的提升不会弹出确认", SevLow, ConfHigh)
	}

	// RDP
	ts := `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`
	rdpEnabled := false
	if v, ok := RegValueText(ts, "fDenyTSConnections"); ok {
		rdpEnabled = v == "0"
		m["rdp_enabled"] = rdpEnabled
	}
	if v, ok := RegValueText(ts+`\WinStations\RDP-Tcp`, "PortNumber"); ok {
		m["rdp_port"] = v
	}
	if v, ok := RegValueText(ts+`\WinStations\RDP-Tcp`, "UserAuthentication"); ok && rdpEnabled && v == "0" {
		add(CatEnvironment, "RDP 未启用网络级别认证(NLA)", "WinStations\\RDP-Tcp UserAuthentication=0", SevMedium, ConfHigh)
	}
	if rdpEnabled {
		add(CatEnvironment, "远程桌面已启用", "fDenyTSConnections=0", SevInfo, ConfHigh)
	}

	// Firewall profiles
	fw := `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`
	for _, prof := range []string{"DomainProfile", "StandardProfile", "PublicProfile"} {
		if v, ok := RegValueText(fw+`\`+prof, "EnableFirewall"); ok && v == "0" {
			add(CatDefenseEvasion, "Windows 防火墙已关闭: "+prof, "EnableFirewall=0", SevMedium, ConfHigh)
		}
	}

	// Defender
	def := `HKLM\SOFTWARE\Microsoft\Windows Defender`
	rtp, _ := RegValueText(def+`\Real-Time Protection`, "DisableRealtimeMonitoring")
	if rtp == "1" {
		add(CatDefenseEvasion, "Defender 实时保护已关闭", "DisableRealtimeMonitoring=1", SevHigh, ConfHigh)
	}
	if v, ok := RegValueText(`HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`, "DisableAntiSpyware"); ok && v == "1" {
		add(CatDefenseEvasion, "Defender 被策略禁用", "策略 DisableAntiSpyware=1", SevHigh, ConfHigh)
	}
	if v, ok := RegValueText(def+`\Signature Updates`, "AVSignatureLastUpdated"); ok {
		if ft, err := time.Parse("2006-01-02T15:04:05Z07:00", v); err == nil {
			m["av_signature_updated"] = v
			if age := time.Since(ft); age > 30*24*time.Hour {
				add(CatEnvironment, "Defender 病毒库超过 30 天未更新", "最后更新: "+v, SevMedium, ConfHigh)
			}
		}
	}
	if v, ok := RegValueText(def+`\Signature Updates`, "AVSignatureVersion"); ok {
		m["av_signature_version"] = v
	}
	for _, kind := range []string{"Paths", "Extensions", "Processes"} {
		if k, err := openRegKey(def + `\Exclusions\` + kind); err == nil {
			var names []string
			for _, v := range k.Values(100) {
				if v.Name != "" {
					names = append(names, v.Name)
				}
			}
			k.Close()
			if len(names) > 0 {
				m["defender_exclusion_"+strings.ToLower(kind)] = names
				add(CatDefenseEvasion, "Defender 存在排除项: "+kind, strings.Join(names, ", "), SevMedium, ConfMedium)
			}
		}
	}

	// LSA and credential settings
	if v, ok := RegValueText(`HKLM\SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL"); ok {
		m["lsa_protection"] = v == "1"
	}
	if v, ok := RegValueText(`HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential"); ok {
		m["wdigest_plaintext"] = v == "1"
		if v == "1" {
			add(CatCredential, "WDigest 明文凭据存储已启用", "UseLogonCredential=1，内存中保留明文密码", SevMedium, ConfHigh)
		}
	}
	if k, err := openRegKey(`HKLM\SYSTEM\CurrentControlSet\Control\Lsa`); err == nil {
		if v, ok := k.Get("Security Packages"); ok && v.Type == regTypeBin {
			if names := multiSz(v.Data); len(names) > 0 {
				m["security_packages"] = names
			}
		}
		k.Close()
	}
	ai1, _ := RegValueText(`HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer`, "AlwaysInstallElevated")
	ai2, _ := RegValueText(`HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer`, "AlwaysInstallElevated")
	if ai1 == "1" && ai2 == "1" {
		add(CatPrivEsc, "AlwaysInstallElevated 已启用", "任何用户都能以 SYSTEM 权限安装 MSI，可被用于提权", SevMedium, ConfHigh)
	}
	if v, ok := RegValueText(`HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "SMB1"); ok && v == "1" {
		add(CatEnvironment, "SMBv1 已启用", "LanmanServer SMB1=1", SevLow, ConfHigh)
	}
	if v, ok := RegValueText(`HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`, "EnableScriptBlockLogging"); ok && v == "1" {
		m["ps_scriptblock_logging"] = true
	}

	// Proxy settings per loaded user hive.
	for _, sid := range LoadedUserSIDs() {
		key := `HKU\` + sid + `\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
		if k, err := openRegKey(key); err == nil {
			on, _ := k.Get("ProxyEnable")
			srv, _ := k.Get("ProxyServer")
			pac, _ := k.Get("AutoConfigURL")
			if on.Dword() == 1 || pac.Str() != "" {
				m["proxy_"+sid] = fmt.Sprintf("enable=%d server=%s pac=%s", on.Dword(), srv.Str(), pac.Str())
			}
			k.Close()
		}
	}

	// Hotfixes (currently installed KBs, newest first).
	if k, err := openRegKey(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages`); err == nil {
		type hf struct {
			kb string
			t  time.Time
		}
		var list []hf
		for _, name := range k.Subkeys(8000) {
			pk, err := openRegKey(`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages\` + name)
			if err != nil {
				continue
			}
			st, _ := pk.Get("CurrentState")
			if st.Dword() == 112 { // Installed
				if mm := reKB.FindStringSubmatch(name); mm != nil {
					list = append(list, hf{mm[1], pk.LastWrite()})
				}
			}
			pk.Close()
		}
		k.Close()
		sort.Slice(list, func(i, j int) bool { return list[i].t.After(list[j].t) })
		kbs := make([]string, 0, len(list))
		for _, h := range list {
			kbs = append(kbs, "KB"+h.kb+" "+h.t.Format("2006-01-02"))
		}
		m["hotfix_count"] = len(kbs)
		if len(kbs) > 40 {
			kbs = kbs[:40]
		}
		m["hotfixes"] = kbs
	}

	// Installed programs: recent ones in full, the rest as a count.
	type prog struct {
		Name, Vendor, Date, Loc string
	}
	var progs []prog
	var roots []string
	roots = append(roots, `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall`)
	for _, sid := range LoadedUserSIDs() {
		roots = append(roots, `HKU\`+sid+`\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`)
	}
	for _, root := range roots {
		k, err := openRegKey(root)
		if err != nil {
			continue
		}
		for _, sub := range k.Subkeys(1500) {
			sk, err := openRegKey(root + `\` + sub)
			if err != nil {
				continue
			}
			name, _ := sk.Get("DisplayName")
			if name.Str() == "" {
				sk.Close()
				continue
			}
			vendor, _ := sk.Get("Publisher")
			date, _ := sk.Get("InstallDate")
			loc, _ := sk.Get("InstallLocation")
			progs = append(progs, prog{name.Str(), vendor.Str(), date.Str(), loc.Str()})
			sk.Close()
		}
		k.Close()
	}
	m["installed_programs"] = len(progs)
	var recent []string
	for _, p := range progs {
		if t, err := time.Parse("20060102", p.Date); err == nil && c.InWindow(t) {
			recent = append(recent, strings.TrimSpace(p.Name+" | "+p.Vendor+" | "+t.Format("2006-01-02")+" | "+p.Loc))
		}
	}
	sort.Strings(recent)
	if len(recent) > 80 {
		recent = recent[:80]
	}
	m["recent_installs"] = recent
	return ModuleResult("system", "system.json", m, fs), nil
}

// multiSz decodes a REG_MULTI_SZ blob.
func multiSz(b []byte) []string {
	var out []string
	for _, s := range strings.Split(u16Bytes(b), "\x00") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
		if len(out) >= 40 {
			break
		}
	}
	return out
}

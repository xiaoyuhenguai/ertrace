//go:build windows

package collect

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

var (
	procOpenSCManagerW     = advapi32.NewProc("OpenSCManagerW")
	procCloseServiceHandle = advapi32.NewProc("CloseServiceHandle")
	procEnumServicesStatEx = advapi32.NewProc("EnumServicesStatusExW")
	procExpandEnvStringsW  = kernel32.NewProc("ExpandEnvironmentStringsW")
)

// Service control manager constants.
const (
	scmConnect   = 0x0001
	scmEnumerate = 0x0004 // EnumServicesStatusEx needs this; standard users have it
	svcWin32     = 0x30
	svcDriver    = 0x0B
	svcStateAll  = 3
)

const servicesKey = `HKLM\SYSTEM\CurrentControlSet\Services`

// serviceInfo is one service or driver with its live state.
type serviceInfo struct {
	Name, Display string
	Type, State   uint32
	PID           int
}

// enumSvcStatusProcess mirrors ENUM_SERVICE_STATUS_PROCESSW.
type enumSvcStatusProcess struct {
	NamePtr, DisplayPtr  uintptr
	Type, State          uint32
	Controls, ExitCode   uint32
	SpecExit, CheckPoint uint32
	WaitHint, PID        uint32
	Flags                uint32
}

// EnumServices lists services of the given types with their running state and
// host PID, paging through the SCM in a bounded buffer.
func EnumServices(types uint32) []serviceInfo {
	scm, _, _ := procOpenSCManagerW.Call(0, 0, scmConnect|scmEnumerate)
	if scm == 0 {
		return nil
	}
	defer procCloseServiceHandle.Call(scm)
	const size = 256 << 10
	buf := make([]byte, size)
	entry := unsafe.Sizeof(enumSvcStatusProcess{})
	var out []serviceInfo
	var resume uint32
	for {
		var needed, returned uint32
		r, _, callErr := procEnumServicesStatEx.Call(scm, 0 /*SC_ENUM_PROCESS_INFO*/, uintptr(types), svcStateAll,
			uintptr(unsafe.Pointer(&buf[0])), size, uintptr(unsafe.Pointer(&needed)),
			uintptr(unsafe.Pointer(&returned)), uintptr(unsafe.Pointer(&resume)), 0)
		for i := uint32(0); i < returned; i++ {
			off := uintptr(i) * entry
			if off+entry > size {
				break
			}
			e := (*enumSvcStatusProcess)(unsafe.Pointer(&buf[off]))
			out = append(out, serviceInfo{
				Name:    utf16Z(buf, e.NamePtr, 512),
				Display: utf16Z(buf, e.DisplayPtr, 512),
				Type:    e.Type,
				State:   e.State,
				PID:     int(e.PID),
			})
		}
		if r != 0 || returned == 0 || callErr != syscall.Errno(errMoreData) {
			return out
		}
	}
}

// expandEnv expands %SystemRoot%-style references with the process environment.
func expandEnv(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	p, _ := syscall.UTF16PtrFromString(s)
	buf := make([]uint16, 4096)
	n, _, _ := procExpandEnvStringsW.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || n > uintptr(len(buf)) {
		return s
	}
	return syscall.UTF16ToString(buf[:int(n)-1])
}

// resolveSystemPath turns the many spellings of a Windows path into a plain
// lowercase drive path: environment references are expanded, \SystemRoot\ and
// bare "system32\x.exe" forms are mapped onto the real Windows directory, and a
// bare program name is looked up where Windows keeps it.
func resolveSystemPath(p string) string {
	s := strings.Trim(strings.TrimSpace(p), `"`)
	s = strings.TrimPrefix(s, `\\?\`)
	s = strings.TrimPrefix(s, `\??\`)
	s = strings.TrimRight(s, ",;")
	s = expandEnv(s)
	root := SystemRoot()
	low := strings.ToLower(s)
	switch {
	case strings.HasPrefix(low, `\systemroot\`):
		s = root + s[len(`\SystemRoot`):]
	case strings.HasPrefix(low, "system32\\"), strings.HasPrefix(low, "syswow64\\"), strings.HasPrefix(low, "systemroot\\"):
		s = root + `\` + s
	case s != "" && !strings.ContainsAny(s, `:\`):
		for _, dir := range []string{`\System32`, `\SysWOW64`} {
			if fileExists(strings.ToLower(root+dir) + `\` + low) {
				return strings.ToLower(root+dir) + `\` + low
			}
		}
	}
	if i := strings.Index(s, " -"); i > 3 && hasScriptExt(s[:i]) {
		s = s[:i]
	}
	return strings.ToLower(s)
}

var scriptExts = []string{".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".msi", ".bat", ".cmd", ".ps1", ".psm1",
	".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".jar"}

// hasScriptExt reports whether a path ends in an executable or script extension.
func hasScriptExt(p string) bool {
	ext := strings.ToLower(filepath.Ext(p))
	for _, e := range scriptExts {
		if ext == e {
			return true
		}
	}
	return false
}

// commandToPath extracts the executable a command line launches.
func commandToPath(cmd string) string {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return ""
	}
	if s[0] == '"' {
		if i := strings.IndexByte(s[1:], '"'); i >= 0 {
			return strings.TrimSpace(s[1 : i+1])
		}
	}
	f := strings.Fields(s)
	if len(f) == 0 {
		return ""
	}
	acc := ""
	for i, part := range f {
		if i > 0 {
			acc += " " + part
		} else {
			acc = part
		}
		if hasScriptExt(acc) {
			return acc
		}
		if i >= 6 {
			break
		}
	}
	return f[0]
}

// regAutoValues lists string values under an autostart key.
func regAutoValues(c *Ctx, kind, keyPath string) []Persist {
	k, err := openRegKey(keyPath)
	if err != nil {
		if !os.IsNotExist(err) {
			c.Fail(keyPath, err)
		}
		return nil
	}
	defer k.Close()
	kt := TimePtr(k.LastWrite())
	var out []Persist
	for _, v := range k.Values(200) {
		if cmd := strings.TrimSpace(v.Str()); v.IsText() && cmd != "" {
			out = append(out, Persist{Kind: kind, Location: keyPath, Name: v.Name, Command: cmd,
				Target: resolveSystemPath(commandToPath(cmd)), KeyTime: kt})
		}
	}
	return out
}

// taskXML is the subset of a scheduled-task definition worth keeping.
type taskXML struct {
	Triggers struct {
		Items []struct {
			XMLName xml.Name
		} `xml:",any"`
	} `xml:"Triggers"`
	Principals struct {
		Principal []struct {
			UserID    string `xml:"UserId"`
			GroupID   string `xml:"GroupId"`
			RunLevel  string `xml:"RunLevel"`
			LogonType string `xml:"LogonType"`
		} `xml:"Principal"`
	} `xml:"Principals"`
	Actions struct {
		Exec []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Exec"`
		ComHandler []struct {
			ClassID string `xml:"ClassId"`
		} `xml:"ComHandler"`
	} `xml:"Actions"`
}

// CollectPersistence walks every common Windows autostart location and tags
// each entry; scoring lives in the rule engine.
func CollectPersistence(c *Ctx) (*Result, error) {
	p := &Persistence{}
	add := func(item Persist) { p.Items = append(p.Items, item) }

	// 1. Run / RunOnce / policy Run for the machine and every loaded user hive.
	roots := []string{"HKLM"}
	users := LoadedUserSIDs()
	if len(users) == 0 {
		roots = append(roots, "HKCU")
	} else {
		for _, sid := range users {
			roots = append(roots, `HKU\`+sid)
		}
	}
	for _, root := range roots {
		for _, sub := range []string{`SOFTWARE\Microsoft\Windows\CurrentVersion`, `SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion`} {
			for _, k := range []string{"Run", "RunOnce"} {
				p.Items = append(p.Items, regAutoValues(c, "run_key", root+`\`+sub+`\`+k)...)
			}
			p.Items = append(p.Items, regAutoValues(c, "run_key", root+`\`+sub+`\Policies\Explorer\Run`)...)
		}
		if root == "HKLM" {
			continue
		}
		// A logon script can be set per user through the environment key.
		env := root + `\Environment`
		if k, err := openRegKey(env); err == nil {
			if v, ok := k.Get("UserInitMprLogonScript"); ok && strings.TrimSpace(v.Str()) != "" {
				p.Items = append(p.Items, Persist{Kind: "logon_script", Location: env, Name: "UserInitMprLogonScript",
					Command: v.Str(), Target: resolveSystemPath(commandToPath(v.Str())), KeyTime: TimePtr(k.LastWrite())})
			}
			k.Close()
		}
	}

	// 2. Winlogon values and hidden logon-screen accounts.
	for _, loc := range []string{`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`} {
		k, err := openRegKey(loc)
		if err != nil {
			continue
		}
		kt := TimePtr(k.LastWrite())
		for _, name := range []string{"Shell", "Userinit", "GinaDLL", "Taskman", "VMApplet", "UIHost", "AppSetup", "UserinitMprLogonScript"} {
			v, ok := k.Get(name)
			if !ok || !v.IsText() {
				continue
			}
			// Userinit may list several programs; any extra one is worth its own entry.
			for _, part := range strings.Split(v.Str(), ",") {
				if part = strings.TrimSpace(part); part != "" {
					add(Persist{Kind: "winlogon", Location: loc, Name: name, Command: part,
						Target: resolveSystemPath(commandToPath(part)), KeyTime: kt})
				}
			}
		}
		k.Close()
	}
	sa := `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList`
	if k, err := openRegKey(sa); err == nil {
		for _, v := range k.Values(100) {
			if v.Dword() == 0 {
				add(Persist{Kind: "hidden_account", Location: sa, Name: v.Name, State: "hidden"})
			}
		}
		k.Close()
	}

	// 3. AppInit_DLLs: a DLL injected into every user process.
	for _, loc := range []string{`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows`, `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows`} {
		k, err := openRegKey(loc)
		if err != nil {
			continue
		}
		if v, ok := k.Get("AppInit_DLLs"); ok && strings.TrimSpace(v.Str()) != "" {
			load, _ := k.Get("LoadAppInit_DLLs")
			add(Persist{Kind: "appinit", Location: loc, Name: "AppInit_DLLs", Command: v.Str(),
				Target: resolveSystemPath(commandToPath(v.Str())), State: "LoadAppInit_DLLs=" + load.Str(), KeyTime: TimePtr(k.LastWrite())})
		}
		k.Close()
	}

	// 4. IFEO debugger/filter hijacks and SilentProcessExit monitors.
	ifeo := `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`
	if k, err := openRegKey(ifeo); err == nil {
		for _, sub := range k.Subkeys(800) {
			sk, err := openRegKey(ifeo + `\` + sub)
			if err != nil {
				continue
			}
			kt := TimePtr(sk.LastWrite())
			if v, ok := sk.Get("Debugger"); ok && strings.TrimSpace(v.Str()) != "" {
				add(Persist{Kind: "ifeo", Location: ifeo, Name: sub, Command: v.Str(),
					Target: resolveSystemPath(commandToPath(v.Str())), KeyTime: kt})
			} else if v, ok := sk.Get("UseFilter"); ok && v.Dword() == 1 {
				if fl, ok := sk.Get("FilterFullPath"); ok && fl.Str() != "" {
					add(Persist{Kind: "ifeo_filter", Location: ifeo, Name: sub, Command: fl.Str(), Target: resolveSystemPath(fl.Str()), KeyTime: kt})
				}
			}
			sk.Close()
		}
		k.Close()
	}
	spe := `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit`
	if k, err := openRegKey(spe); err == nil {
		for _, sub := range k.Subkeys(200) {
			sk, err := openRegKey(spe + `\` + sub)
			if err != nil {
				continue
			}
			if v, ok := sk.Get("MonitorProcess"); ok && strings.TrimSpace(v.Str()) != "" {
				add(Persist{Kind: "silent_process_exit", Location: spe, Name: sub, Command: v.Str(),
					Target: resolveSystemPath(commandToPath(v.Str())), KeyTime: TimePtr(sk.LastWrite())})
			}
			sk.Close()
		}
		k.Close()
	}

	// 5. Active Setup stub commands.
	for _, as := range []string{`HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components`, `HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`} {
		k, err := openRegKey(as)
		if err != nil {
			continue
		}
		for _, sub := range k.Subkeys(600) {
			sk, err := openRegKey(as + `\` + sub)
			if err != nil {
				continue
			}
			if v, ok := sk.Get("StubPath"); ok && strings.TrimSpace(v.Str()) != "" {
				add(Persist{Kind: "active_setup", Location: as, Name: sub, Command: v.Str(),
					Target: resolveSystemPath(commandToPath(v.Str())), KeyTime: TimePtr(sk.LastWrite())})
			}
			sk.Close()
		}
		k.Close()
	}

	// 6. Services and drivers: definition from the registry, state from the SCM.
	if k, err := openRegKey(servicesKey); err == nil {
		states := map[string]serviceInfo{}
		for _, s := range EnumServices(svcWin32 | svcDriver) {
			states[strings.ToLower(s.Name)] = s
		}
		for _, name := range k.Subkeys(3000) {
			sk, err := openRegKey(servicesKey + `\` + name)
			if err != nil {
				continue
			}
			img, _ := sk.Get("ImagePath")
			start, _ := sk.Get("Start")
			typ, _ := sk.Get("Type")
			obj, _ := sk.Get("ObjectName")
			kt := sk.LastWrite()
			raw := strings.TrimSpace(img.Str())
			target := resolveSystemPath(commandToPath(raw))
			kind := "service"
			if typ.Dword()&0x3 != 0 { // SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER
				kind = "driver"
			}
			if strings.Contains(strings.ToLower(raw), "svchost") {
				if pk, err := openRegKey(servicesKey + `\` + name + `\Parameters`); err == nil {
					if v, ok := pk.Get("ServiceDll"); ok && v.Str() != "" {
						target = resolveSystemPath(v.Str())
					}
					pk.Close()
				}
			}
			sk.Close()
			if raw == "" && kind == "service" {
				continue // kernel-built-in service with no image
			}
			state := "stopped start=" + startTypeName(start.Dword())
			if s, ok := states[strings.ToLower(name)]; ok && s.State == 4 {
				state = fmt.Sprintf("running pid=%d start=%s", s.PID, startTypeName(start.Dword()))
			}
			add(Persist{Kind: kind, Location: servicesKey + `\` + name, Name: name, Command: raw, Target: target,
				User: obj.Str(), State: state, KeyTime: TimePtr(kt)})
		}
		k.Close()
	} else {
		c.Fail("服务列表", err)
	}

	// 7. Scheduled tasks (definition files are admin-readable only).
	tasksRoot := SystemRoot() + `\System32\Tasks`
	_, complete, err := WalkTree(c, tasksRoot, WalkOpts{Depth: 8, MaxEntries: 5000}, func(path string, d os.DirEntry) error {
		if c.Err() != nil {
			return c.Err()
		}
		data, err := ReadFileCap(path, 512<<10)
		if err != nil {
			c.Fail(path, err)
			return nil
		}
		var t taskXML
		if xml.Unmarshal(data, &t) != nil {
			return nil
		}
		var cmds, users, triggers []string
		for _, e := range t.Actions.Exec {
			cmds = append(cmds, strings.TrimSpace(e.Command+" "+e.Arguments))
		}
		for _, e := range t.Actions.ComHandler {
			cmds = append(cmds, "comhandler:"+e.ClassID)
		}
		for _, pr := range t.Principals.Principal {
			if u := pr.UserID + pr.GroupID; u != "" {
				users = append(users, u)
			}
		}
		for _, tr := range t.Triggers.Items {
			triggers = append(triggers, tr.XMLName.Local)
		}
		mt, _ := d.Info()
		cmd := strings.Join(cmds, " & ")
		add(Persist{Kind: "scheduled_task", Location: path, Name: strings.TrimSuffix(filepath.Base(path), ".xml"),
			Command: cmd, Target: resolveSystemPath(commandToPath(cmd)), User: strings.Join(users, ","),
			State: "triggers=" + strings.Join(triggers, ","), Mtime: TimePtr(mt.ModTime())})
		return nil
	})
	if err != nil {
		c.Fail("计划任务目录", err)
	} else if !complete {
		c.Skip("计划任务目录", "目录过大或超时，仅采集了部分任务")
	}

	// 8. Startup folders: shortcuts are followed to what they really start.
	startupDirs := []string{SystemRoot() + `\System32\config\systemprofile\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`}
	if pd := os.Getenv("ProgramData"); pd != "" {
		startupDirs = append(startupDirs, pd+`\Microsoft\Windows\Start Menu\Programs\Startup`)
	}
	for _, prof := range UserProfiles() {
		startupDirs = append(startupDirs, filepath.Join(prof, `AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`))
	}
	for _, dir := range startupDirs {
		names, err := DirNames(dir, 100)
		if err != nil {
			continue
		}
		for _, nm := range names {
			full := filepath.Join(dir, nm)
			st, err := os.Stat(full)
			if err != nil || st.IsDir() || strings.EqualFold(nm, "desktop.ini") {
				continue
			}
			item := Persist{Kind: "startup_folder", Location: dir, Name: nm, Mtime: TimePtr(st.ModTime())}
			switch {
			case strings.EqualFold(filepath.Ext(nm), ".lnk"):
				if t := lnkTarget(full); t != "" {
					item.Command, item.Target = t, resolveSystemPath(t)
				} else {
					item.Command = "(快捷方式目标无法解析)"
				}
			case hasScriptExt(nm):
				item.Command, item.Target = full, strings.ToLower(full)
			default:
				continue // documents and the like do not execute at logon
			}
			add(item)
		}
	}

	// 9. Group policy logon/startup scripts.
	for _, f := range []string{`GroupPolicy\User\Scripts\scripts.ini`, `GroupPolicy\User\Scripts\psscripts.ini`, `GroupPolicy\Machine\Scripts\scripts.ini`, `GroupPolicy\Machine\Scripts\psscripts.ini`} {
		if b, err := ReadFileCap(filepath.Join(SystemRoot(), "System32", f), 64<<10); err == nil && len(bytes.TrimSpace(b)) > 0 {
			add(Persist{Kind: "gpo_script", Location: filepath.Join(SystemRoot(), "System32", f), Command: Clip(string(b), 2000)})
		}
	}

	// 10. WMI permanent event subscriptions, asked from the WMI service itself.
	sub, err := wmiSubscriptions()
	if err != nil {
		c.Skip("WMI 事件订阅", ErrText(err))
	} else {
		p.Items = append(p.Items, sub...)
	}

	tagPersistence(c, p)
	return ModuleResult("persistence", "persistence.json", p, nil), nil
}

// lnkTarget reads the local path a shortcut points to out of its LinkInfo
// record. Only the first megabyte is read and malformed files yield "".
func lnkTarget(path string) string {
	b, err := ReadFileCap(path, 1<<20)
	if err != nil || len(b) < 0x4C || binary.LittleEndian.Uint32(b) != 0x4C {
		return ""
	}
	flags := binary.LittleEndian.Uint32(b[0x14:])
	off := 0x4C
	if flags&0x1 != 0 { // HasLinkTargetIDList
		off += 2 + int(binary.LittleEndian.Uint16(b[off:]))
	}
	if flags&0x2 == 0 || off+0x24 > len(b) { // HasLinkInfo
		return ""
	}
	li := off
	size := int(binary.LittleEndian.Uint32(b[li:]))
	if li+size > len(b) {
		size = len(b) - li
	}
	if header := int(binary.LittleEndian.Uint32(b[li+4:])); header >= 0x24 && li+0x40 <= len(b) {
		if uo := int(binary.LittleEndian.Uint32(b[li+0x3C:])); uo > 0 && uo+2 <= size {
			var units []uint16
			for p := li + uo; p+2 <= li+size; p += 2 {
				if u := binary.LittleEndian.Uint16(b[p:]); u == 0 {
					break
				} else {
					units = append(units, u)
				}
			}
			if s := string(utf16.Decode(units)); strings.Contains(s, `:\`) {
				return s
			}
		}
	}
	if ao := int(binary.LittleEndian.Uint32(b[li+0x10:])); ao > 0 && li+ao < len(b) {
		rest := b[li+ao:]
		end := bytes.IndexByte(rest, 0)
		if end > 0 {
			return string(rest[:end])
		}
	}
	return ""
}

func startTypeName(v uint32) string {
	switch v {
	case 0:
		return "boot"
	case 1:
		return "system"
	case 2:
		return "auto"
	case 3:
		return "demand"
	case 4:
		return "disabled"
	}
	return "unknown"
}

// isDefaultWinlogon recognises one component of a Winlogon value as shipped by
// Windows. Anything else has been added or rewritten by someone.
func isDefaultWinlogon(name, val string) bool {
	v := strings.ToLower(strings.TrimSpace(val))
	switch name {
	case "Shell":
		return v == "explorer.exe" || v == `\windows\explorer.exe` || v == `c:\windows\explorer.exe`
	case "Userinit":
		return v == "userinit.exe" || strings.HasSuffix(v, `\system32\userinit.exe`)
	case "VMApplet":
		return v == "systempropertiesperformance.exe" || v == "systempropertiesperformance.exe /pagefile" ||
			strings.HasSuffix(v, `\system32\systempropertiesperformance.exe /pagefile`)
	case "AppSetup":
		return v == "regsvr32 /s mcds32.dll"
	case "UIHost":
		return v == "logonui.exe"
	}
	return false
}

// tagPersistence sets the Flags the rule engine scores.
func tagPersistence(c *Ctx, p *Persistence) {
	sigBudget := 300
	systemDir := strings.ToLower(SystemRoot()) + `\`
	for i := range p.Items {
		it := &p.Items[i]
		target := strings.ToLower(it.Target)
		if target != "" {
			switch {
			case TempWinPath(target):
				it.Flags = append(it.Flags, "temp_target")
			case WritableWinPath(target):
				it.Flags = append(it.Flags, "writable_target")
			}
			exists := fileExists(target)
			if !exists && !strings.ContainsAny(target, " *?") && hasScriptExt(target) {
				it.Flags = append(it.Flags, "missing_target")
			}
			// Winlogon targets inside the Windows directory are verified too: a
			// rewritten value that still points at a Microsoft-signed system
			// file is harmless, anything else is not.
			worthSig := hasScriptExt(target) && (it.Kind == "winlogon" || !strings.HasPrefix(target, systemDir))
			userEntry := it.Kind == "run_key" || it.Kind == "scheduled_task" || it.Kind == "ifeo" || it.Kind == "appinit" || len(it.Flags) > 0
			if exists && sigBudget > 0 && worthSig && userEntry {
				sigBudget--
				it.Signed, it.Signer = Signature(target)
				switch it.Signed {
				case SigUnsigned:
					it.Flags = append(it.Flags, "unsigned_target")
				case SigUntrusted, SigModified:
					it.Flags = append(it.Flags, "untrusted_target")
				}
			}
		}
		if _, score := CmdRisk(it.Command); score >= 30 {
			it.Flags = append(it.Flags, "risky_command")
		}
		// Service keys and the Winlogon key are rewritten by the OS itself at
		// any update or boot, so a recent write time says nothing there.
		switch it.Kind {
		case "service", "driver", "winlogon":
		default:
			if (it.KeyTime != nil && c.InWindow(*it.KeyTime)) || (it.Mtime != nil && c.InWindow(*it.Mtime)) {
				it.Flags = append(it.Flags, "recent")
			}
		}
		switch it.Kind {
		case "ifeo", "ifeo_filter", "silent_process_exit", "appinit":
			it.Flags = append(it.Flags, "hijack")
		case "hidden_account":
			// Hidden logon entries are also used by sandbox/helper accounts.
			// The rule engine raises it to hijack only when the account is
			// privileged (see analy.runPersistence).
			it.Flags = append(it.Flags, "hidden_account")
		case "winlogon":
			if !isDefaultWinlogon(it.Name, it.Command) {
				msSigned := it.Signed == SigCatalog || (it.Signed == SigOK && IsMicrosoftSigner(it.Signer))
				if !msSigned {
					it.Flags = append(it.Flags, "winlogon_hijack")
				}
			}
		case "driver":
			if target != "" && !strings.HasPrefix(target, systemDir) {
				it.Flags = append(it.Flags, "driver_outside_system")
			}
			unquotedServicePath(it)
		case "service":
			unquotedServicePath(it)
		case "wmi_consumer":
			it.Flags = append(it.Flags, "wmi_subscription")
			if _, score := ScriptRisk(it.Command); score >= 30 {
				it.Flags = append(it.Flags, "risky_command")
			}
		case "wmi_consumer_other":
			it.Flags = append(it.Flags, "wmi_consumer")
		case "wmi_filter":
			it.Flags = append(it.Flags, "wmi_filter")
		case "startup_folder":
			// A program or script dropped straight into the folder; a shortcut to
			// an installed program is how the folder is meant to be used.
			if hasScriptExt(target) && !strings.EqualFold(filepath.Ext(it.Name), ".lnk") {
				it.Flags = append(it.Flags, "startup_script")
			}
		}
	}
}

// unquotedServicePath flags an ImagePath that is not quoted although the
// program path contains a space, the classic unquoted-service-path weakness.
func unquotedServicePath(it *Persist) {
	raw := strings.TrimSpace(it.Command)
	if raw == "" || raw[0] == '"' {
		return
	}
	if path := expandEnv(commandToPath(raw)); strings.Contains(path, " ") {
		it.Flags = append(it.Flags, "unquoted_service_path")
	}
}

//go:build windows

package collect

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

// Program execution traces: what Windows remembers about what ran, who ran it
// and when. They outlive processes and files, which makes them the main
// evidence for malware that cleaned up after itself.
//
// Sources, in order of usefulness: UserAssist and BAM (time and user),
// Prefetch and Amcache (elevated only), then the path-only records of
// MuiCache, the Program Compatibility Assistant and the application
// compatibility cache, which also covers programs started by services.
var procQueryDosDevice = kernel32.NewProc("QueryDosDeviceW")

// execTools are programs attackers abuse as launchers.
var execTools = map[string]bool{
	"cmd.exe": true, "powershell.exe": true, "pwsh.exe": true, "wscript.exe": true, "cscript.exe": true,
	"mshta.exe": true, "rundll32.exe": true, "regsvr32.exe": true, "certutil.exe": true, "bitsadmin.exe": true,
	"net.exe": true, "net1.exe": true, "nltest.exe": true, "whoami.exe": true, "systeminfo.exe": true,
	"tasklist.exe": true, "netstat.exe": true, "quser.exe": true, "qwinsta.exe": true, "mstsc.exe": true,
	"reg.exe": true, "sc.exe": true, "schtasks.exe": true, "wmic.exe": true, "vssadmin.exe": true, "forfiles.exe": true,
	"msbuild.exe": true, "installutil.exe": true, "regasm.exe": true, "regsvcs.exe": true, "msxsl.exe": true,
	"psexec.exe": true, "psexesvc.exe": true, "adfind.exe": true, "nmap.exe": true, "rclone.exe": true,
	"ssh.exe": true, "scp.exe": true, "sftp.exe": true, "plink.exe": true, "curl.exe": true, "wget.exe": true,
	"7z.exe": true, "rar.exe": true, "nc.exe": true, "ncat.exe": true, "nircmd.exe": true, "ftp.exe": true,
	"procdump.exe": true, "procdump64.exe": true, "mimikatz.exe": true, "frp.exe": true, "ngrok.exe": true,
	"chisel.exe": true, "gost.exe": true, "socat.exe": true, "python.exe": true, "pythonw.exe": true, "wsl.exe": true,
}

// scriptFileExts are interpreted script types, as opposed to executables.
var scriptFileExts = map[string]bool{
	".ps1": true, ".psm1": true, ".ps1xml": true, ".vbs": true, ".vbe": true, ".js": true, ".jse": true,
	".wsf": true, ".wsh": true, ".hta": true, ".bat": true, ".cmd": true, ".sct": true, ".xll": true,
}

// vendorNoise marks directories where well-known desktop software lives and
// runs from all day; execution from there carries no information.
var vendorNoise = []string{
	`\windows\`, `\windowsapps\`, `\program files`, `\programdata\microsoft\`, `\package cache\`,
	`\appdata\local\packages\`, `\appdata\local\microsoft\`, `\appdata\roaming\microsoft\`,
	`\google\chrome\`, `\microsoft\edge\`, `\mozilla firefox\`, `\programs\python\`, `\nodejs\`, `\node_modules\`,
	`\jetbrains\`, `\visual studio\`, `\microsoft vs code\`, `\chocolatey\`, `\squirreltemp\`, `\docker\`, `\git\`,
}

func isScriptFile(low string) bool { return scriptFileExts[filepath.Ext(low)] }

// regValueOf reads one registry value as raw bytes.
func regValueOf(path, name string) ([]byte, bool) {
	k, err := openRegKey(path)
	if err != nil {
		return nil, false
	}
	defer k.Close()
	v, ok := k.Get(name)
	if !ok {
		return nil, false
	}
	return v.Data, true
}

// deviceMap maps NT device names of the drive letters to "c:"-style roots.
func deviceMap() map[string]string {
	out := map[string]string{}
	buf := make([]uint16, 1024)
	for letter := 'C'; letter <= 'Z'; letter++ {
		name, _ := syscall.UTF16PtrFromString(string(letter) + ":")
		n, _, _ := procQueryDosDevice.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n == 0 {
			continue
		}
		dev := strings.ToLower(syscall.UTF16ToString(buf[:n]))
		out[dev] = strings.ToLower(string(letter) + ":")
		out[strings.ToLower(`\globalroot`)+dev] = strings.ToLower(string(letter) + ":")
	}
	return out
}

// normalizeWinPath turns NT and native spellings of a path into a plain one.
func normalizeWinPath(p string, devices map[string]string) string {
	low := strings.ToLower(p)
	switch {
	case strings.HasPrefix(low, `\\?\`), strings.HasPrefix(low, `\??\`):
		p = p[4:]
	case strings.HasPrefix(low, `\systemroot\`):
		p = SystemRoot() + p[len(`\SystemRoot`):]
	case strings.HasPrefix(low, `\device\`), strings.HasPrefix(low, `\globalroot\device\`):
		for dev, letter := range devices {
			if strings.HasPrefix(low, dev) {
				p = letter + p[len(dev):]
				break
			}
		}
	}
	return strings.ToLower(p)
}

// tracePriority ranks a trace: 0 is most worth a reader's attention.
func tracePriority(t ExecTrace) int {
	low := strings.ToLower(t.Path)
	base := strings.ToLower(t.Name)
	if low == "" { // Prefetch: only the program's name is known
		if execTools[base] {
			return 3
		}
		return 6
	}
	tool := execTools[base]
	if SystemWinPath(low) && !tool {
		return 9 // platform component
	}
	if !tool {
		for _, v := range vendorNoise {
			if strings.Contains(low, v) {
				return 8
			}
		}
	}
	writable := TempWinPath(low) || WritableWinPath(low)
	switch {
	case tool && writable:
		return 0
	case isScriptFile(low) && writable:
		return 1
	case TempWinPath(low):
		return 2
	case tool:
		return 3
	case writable:
		return 4
	}
	return 7
}

// rot13 decodes UserAssist value names. The whole name is rotated, {GUID}
// parts included: {1NP14R77-02R7-...} is the System32 known-folder GUID.
func rot13(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			r = 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			r = 'A' + (r-'A'+13)%26
		}
		b.WriteRune(r)
	}
	return b.String()
}

// userRegRoots lists the per-user registry roots worth reading.
func userRegRoots() []string {
	sids := LoadedUserSIDs()
	if len(sids) == 0 {
		return []string{"HKCU"}
	}
	out := make([]string, 0, len(sids))
	for _, sid := range sids {
		out = append(out, `HKU\`+sid)
	}
	return out
}

func rootUser(root string) string {
	if i := strings.IndexByte(root, '\\'); i >= 0 {
		return SIDName(root[i+1:])
	}
	return os.Getenv("USERNAME")
}

// readUserAssist collects what each user started from Explorer, with the
// last start time and a run count.
func readUserAssist(root, user string, add func(ExecTrace)) {
	base := root + `\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`
	k, err := openRegKey(base)
	if err != nil {
		return
	}
	defer k.Close()
	for _, guid := range k.Subkeys(64) {
		gk, err := openRegKey(base + `\` + guid)
		if err != nil {
			continue
		}
		ck, err := openRegKey(base + `\` + guid + `\Count`)
		gk.Close()
		if err != nil {
			continue
		}
		for _, v := range ck.Values(600) {
			if len(v.Data) < 68 {
				continue
			}
			path := rot13(v.Name)
			if !strings.ContainsAny(path, `:\`) && !execTools[strings.ToLower(filepath.Base(path))] {
				continue // an AppUserModelID or bare alias, not a file path
			}
			add(ExecTrace{Source: "userassist", User: user, Path: path,
				Count: int(binary.LittleEndian.Uint32(v.Data[4:8])),
				Last:  TimePtr(filetime(int64(binary.LittleEndian.Uint64(v.Data[60:68]))))})
		}
		ck.Close()
	}
}

// readBAM collects the Background Activity Moderator's record of every
// program started per user, with its last start time.
func readBAM(add func(ExecTrace)) {
	for _, key := range []string{`HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings`, `HKLM\SYSTEM\CurrentControlSet\Services\bam\UserSettings`} {
		k, err := openRegKey(key)
		if err != nil {
			continue
		}
		for _, sid := range k.Subkeys(200) {
			sk, err := openRegKey(key + `\` + sid)
			if err != nil {
				continue
			}
			user := SIDName(sid)
			for _, v := range sk.Values(2000) {
				if len(v.Data) >= 8 {
					add(ExecTrace{Source: "bam", User: user, Path: v.Name,
						Last: TimePtr(filetime(int64(binary.LittleEndian.Uint64(v.Data))))})
				}
			}
			sk.Close()
		}
		k.Close()
	}
}

// readNamedPaths collects keys whose value names are program paths
// (MuiCache, the Program Compatibility Assistant store).
func readNamedPaths(keyPath, source, user string, add func(ExecTrace)) {
	k, err := openRegKey(keyPath)
	if err != nil {
		return
	}
	defer k.Close()
	for _, v := range k.Values(4000) {
		name := v.Name
		if i := strings.Index(name, ".FriendlyAppName"); i > 0 {
			name = name[:i]
		}
		if i := strings.Index(name, ".ApplicationCompany"); i > 0 {
			name = name[:i]
		}
		if !strings.ContainsAny(name, `:\`) {
			continue
		}
		add(ExecTrace{Source: source, User: user, Path: name})
	}
}

var shimPathRe = regexp.MustCompile(`(?i)\\(?:device\\harddiskvolume\d+|globalroot\\device\\harddiskvolume\d+|\?\?\\[a-z]:)\\[^\x00-\x1f"]{1,600}`)

// readShimcache pulls program paths out of the application compatibility
// cache. The binary layout differs per build, but every entry carries the
// path as UTF-16 text, so the paths are read out of the decoded blob.
func readShimcache(add func(ExecTrace)) {
	data, ok := regValueOf(`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`, "")
	if !ok || len(data) < 64 || len(data) > 64<<20 {
		return
	}
	text := string(utf16.Decode(unsafe.Slice((*uint16)(unsafe.Pointer(&data[0])), len(data)/2)))
	for _, m := range shimPathRe.FindAllString(text, 8000) {
		add(ExecTrace{Source: "shimcache", Path: m})
	}
}

// readPrefetch lists prefetch files: creation time is the first run,
// modification time the last. Only administrators can read the directory.
func readPrefetch(c *Ctx, add func(ExecTrace)) {
	dir := SystemRoot() + `\Prefetch`
	names, err := DirNames(dir, 5000)
	if err != nil {
		c.Skip("Prefetch", ErrText(err))
		return
	}
	for _, name := range names {
		if !strings.HasSuffix(strings.ToLower(name), ".pf") {
			continue
		}
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		base := name[:len(name)-3]
		if i := strings.LastIndexByte(base, '-'); i > 0 {
			base = base[:i]
		}
		add(ExecTrace{Source: "prefetch", Name: base, First: TimePtr(createTime(st)), Last: TimePtr(st.ModTime())})
	}
}

// readAmcache copies the Amcache hive and lists the programs it recorded.
// The file is held by the system, so it is read through a private copy.
func readAmcache(c *Ctx, add func(ExecTrace)) {
	src := SystemRoot() + `\appcompat\Programs\Amcache.hve`
	dst := filepath.Join(os.TempDir(), fmt.Sprintf("ertrace-amcache-%d.hve", os.Getpid()))
	if _, _, err := SaveTail(c, src, dst, 1<<30); err != nil {
		c.Skip("Amcache", ErrText(err))
		return
	}
	defer os.Remove(dst)
	root, err := LoadAppHive(dst)
	if err != nil {
		c.Skip("Amcache", ErrText(err))
		return
	}
	defer root.Close()
	file, err := openRegUnder(root.h, `Root\File`)
	if err != nil {
		return
	}
	defer file.Close()
	n := 0
	for _, vendor := range file.Subkeys(6000) {
		vk, err := openRegUnder(root.h, `Root\File\`+vendor)
		if err != nil {
			continue
		}
		for _, id := range vk.Subkeys(500) {
			ek, err := openRegUnder(root.h, `Root\File\`+vendor+`\`+id)
			if err != nil {
				continue
			}
			path, _ := ek.Get("LowerCaseLongPath")
			prod, _ := ek.Get("ProductName")
			ver, _ := ek.Get("BinFileVersion")
			t := TimePtr(ek.LastWrite())
			ek.Close()
			if path.Str() == "" {
				continue
			}
			add(ExecTrace{Source: "amcache", User: "SYSTEM", Path: path.Str(), First: t,
				Extra: Clip(strings.TrimSpace(prod.Str()+" "+ver.Str()), 120)})
			if n++; n >= 6000 {
				vk.Close()
				return
			}
		}
		vk.Close()
	}
}

// CollectExecTraces gathers every execution artifact it can read and keeps
// the entries a reader can act on.
func CollectExecTraces(c *Ctx) (*Result, error) {
	devices := deviceMap()
	type item struct {
		t   ExecTrace
		pri int
	}
	byKey := map[string]*item{}
	var order []string
	add := func(t ExecTrace) {
		t.Path = normalizeWinPath(strings.TrimSpace(t.Path), devices)
		t.Name = filepath.Base(t.Path)
		if t.Name == "." || t.Name == "" {
			t.Name = t.Path
		}
		key := strings.ToLower(t.Path)
		if key == "" {
			key = "pf:" + strings.ToLower(t.Name)
		}
		if strings.ContainsAny(key, "*?") || len(key) > 520 {
			return
		}
		if it := byKey[key]; it != nil {
			// Merge: keep the dated record, the earliest first sighting and the largest count.
			if it.t.Last == nil {
				it.t.Last = t.Last
			}
			if it.t.First == nil || (t.First != nil && t.First.Before(*it.t.First)) {
				it.t.First = t.First
			}
			if t.Count > it.t.Count {
				it.t.Count = t.Count
			}
			if it.t.User == "" {
				it.t.User = t.User
			}
			if t.Extra != "" {
				it.t.Extra = t.Extra
			}
			return
		}
		if len(byKey) >= 15000 {
			return
		}
		byKey[key] = &item{t: t, pri: tracePriority(t)}
		order = append(order, key)
	}

	for _, root := range userRegRoots() {
		user := rootUser(root)
		readUserAssist(root, user, add)
		readNamedPaths(root+`\SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache`, "muicache", user, add)
		readNamedPaths(root+`\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store`, "pca", user, add)
	}
	readBAM(add)
	readNamedPaths(`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store`, "pca", "", add)
	readShimcache(add)
	readPrefetch(c, add)
	if c.Opts.Privileged {
		readAmcache(c, add)
	}

	var items []*item
	for _, k := range order {
		items = append(items, byKey[k])
	}
	last := func(t ExecTrace) time.Time {
		if t.Last != nil {
			return *t.Last
		}
		return time.Time{}
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].pri != items[j].pri {
			return items[i].pri < items[j].pri
		}
		return last(items[i].t).After(last(items[j].t))
	})
	caps := map[int]int{0: 120, 1: 120, 2: 150, 3: 30, 4: 150, 6: 60, 7: 60}
	kept := map[int]int{}
	out := &ExecTraces{}
	var findings []Finding
	for _, it := range items {
		if it.pri >= 8 || kept[it.pri] >= caps[it.pri] {
			continue
		}
		// Lower-priority groups are only interesting when the run falls in the window.
		if it.pri >= 3 && (it.t.Last == nil || !c.InWindow(*it.t.Last)) {
			continue
		}
		kept[it.pri]++
		out.Items = append(out.Items, it.t)
		switch it.pri {
		case 0:
			if len(findings) < 60 {
				findings = append(findings, Finding{Category: CatExecution, Title: "从可写目录运行过内置工具: " + it.t.Name, Severity: SevMedium, Confidence: ConfMedium,
					Detail: fmt.Sprintf("%s 曾启动 %s（%s）", it.t.User, it.t.Name, it.t.Path), Time: it.t.Last,
					Subjects: []string{"exec:" + it.t.Path}})
			}
		case 1:
			if len(findings) < 60 {
				findings = append(findings, Finding{Category: CatExecution, Title: "从可写目录运行过脚本: " + it.t.Name, Severity: SevMedium, Confidence: ConfMedium,
					Detail: fmt.Sprintf("%s 曾运行 %s（%s）", it.t.User, it.t.Name, it.t.Path), Time: it.t.Last,
					Subjects: []string{"exec:" + it.t.Path}})
			}
		}
	}
	return ModuleResult("exec_traces", "exec_traces.json", out, findings), nil
}

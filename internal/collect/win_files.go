//go:build windows

package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Files dropped where malware drops them: executables and scripts that
// appeared or changed inside the analysis window. Every walk is bounded in
// time and entry count, and only the most telling candidates are hashed,
// signature-checked and inspected for alternate data streams.
var (
	procFindFirstStreamW = kernel32.NewProc("FindFirstStreamW")
	procFindNextStreamW  = kernel32.NewProc("FindNextStreamW")
	procGetLogicalDrives = kernel32.NewProc("GetLogicalDrives")
	procGetDriveTypeW    = kernel32.NewProc("GetDriveTypeW")
)

// findStreamData mirrors WIN32_FIND_STREAM_DATA.
type findStreamData struct {
	Size int64
	Name [296]uint16
}

// binaryExts are compiled file types, as opposed to scripts.
var binaryExts = map[string]bool{
	".exe": true, ".dll": true, ".sys": true, ".scr": true, ".com": true, ".pif": true, ".cpl": true,
	".msi": true, ".msp": true, ".jar": true, ".ocx": true, ".drv": true,
}

// scanRoot is one directory to walk. kind is where the root sits on the
// trust scale: "temp" (never legitimate), "writable" (common, suspicious
// only with other traits) or "system" (only unsigned files matter).
type scanRoot struct {
	path  string
	depth int
	kind  string
	max   int
}

// fixedDrives lists the root directories of local fixed drives.
func fixedDrives() []string {
	var out []string
	mask, _, _ := procGetLogicalDrives.Call()
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		p, _ := syscall.UTF16PtrFromString(root)
		if t, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(p))); t == 3 /*DRIVE_FIXED*/ {
			out = append(out, root)
		}
	}
	return out
}

// scanRoots lists the drop locations, best effort: roots that do not exist
// or cannot be opened are skipped by the walk.
func scanRoots() []scanRoot {
	win := SystemRoot()
	roots := []scanRoot{
		{os.TempDir(), 5, "temp", 40000},
		{win + `\Temp`, 4, "temp", 20000},
		{os.Getenv("ProgramData"), 2, "writable", 20000},
		{`C:\Users\Public`, 4, "temp", 10000},
		{`C:\PerfLogs`, 3, "temp", 5000},
		{win + `\System32`, 0, "system", 15000},
		{win + `\SysWOW64`, 0, "system", 12000},
		{win + `\System32\drivers`, 1, "system", 12000},
		{win + `\System32\wbem`, 0, "system", 5000},
		{win + `\Fonts`, 0, "system", 6000},
		{win + `\addins`, 1, "system", 2000},
		{win + `\debug`, 2, "system", 3000},
		{win + `\System32\config\systemprofile`, 4, "writable", 6000},
	}
	seen := map[string]bool{}
	for _, r := range roots {
		seen[strings.ToLower(r.path)] = true
	}
	type profilePart struct {
		dir   string
		depth int
		max   int
	}
	parts := []profilePart{
		{`Downloads`, 3, 8000}, {`Desktop`, 3, 8000}, {`AppData\Local`, 1, 6000}, {`AppData\Roaming`, 1, 6000},
		{`Documents`, 1, 4000}, {`AppData\Local\Microsoft\Windows\INetCache`, 4, 6000},
		{`AppData\Roaming\Microsoft\Windows\Start Menu`, 5, 4000},
	}
	for _, prof := range UserProfiles() {
		for _, part := range parts {
			p := filepath.Join(prof, filepath.FromSlash(part.dir))
			if !seen[strings.ToLower(p)] {
				seen[strings.ToLower(p)] = true
				roots = append(roots, scanRoot{p, part.depth, "writable", part.max})
			}
		}
	}
	for _, d := range fixedDrives() {
		roots = append(roots, scanRoot{d, 0, "writable", 3000})
	}
	return roots
}

// candidateFile decides whether a file is worth recording and why.
func candidateFile(c *Ctx, p string, d os.DirEntry, kind string) (FileItem, bool) {
	ext := strings.ToLower(filepath.Ext(p))
	script := scriptFileExts[ext]
	binary := binaryExts[ext]
	if ext == ".lnk" || (!script && !binary && !hasScriptExt(p)) {
		return FileItem{}, false
	}
	info, err := d.Info()
	if err != nil || !info.Mode().IsRegular() {
		return FileItem{}, false
	}
	mt, ct := info.ModTime(), createTime(info)
	if !c.InWindow(mt) && !c.InWindow(ct) {
		return FileItem{}, false
	}
	base := strings.ToLower(filepath.Base(p))
	hidden, system := false, false
	if st, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
		hidden = st.FileAttributes&0x2 != 0
		system = st.FileAttributes&0x4 != 0
	}
	// Files Windows marks hidden + system outside the temp areas (pagefile,
	// hiberfil, recycle-bin metadata) belong to the platform.
	if hidden && system && kind != "temp" {
		return FileItem{}, false
	}
	it := FileItem{Path: p, Size: info.Size(), Mtime: TimePtr(mt), Ctime: TimePtr(ct), Hidden: hidden, Score: 5}
	switch kind {
	case "temp":
		if script {
			it.Reasons = []string{"script_in_temp"}
			it.Score = 2
		} else {
			it.Reasons = []string{"temp_exec"}
			it.Score = 3
		}
	case "system":
		if binary {
			// Platform updates replace signed files all the time; only what
			// Microsoft did not sign stands out.
			switch st, signer := Signature(p); st {
			case SigOK, SigCatalog:
				if IsMicrosoftSigner(signer) {
					return FileItem{}, false
				}
				it.Reasons = []string{"recent_vendor_binary"}
			default:
				it.Reasons = []string{"recent_system_binary"}
			}
		} else {
			it.Reasons = []string{"script_in_system_dir"}
		}
		it.Score = 4
	default:
		if script {
			it.Reasons = []string{"writable_script"}
		} else {
			it.Reasons = []string{"writable_exec"}
		}
		it.Score = 5
	}
	if hidden {
		it.Reasons = append(it.Reasons, "hidden_file")
		it.Score = 1
	}
	if strings.HasPrefix(base, ".") {
		it.Reasons = append(it.Reasons, "hidden_name")
	}
	if isMasquerade(base) {
		it.Reasons = append(it.Reasons, "masquerade_name")
		it.Score = 0
	}
	return it, true
}

// fileStreams lists a file's alternate data streams (the default stream is
// left out).
func fileStreams(path string) []string {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil
	}
	var data findStreamData
	h, _, _ := procFindFirstStreamW.Call(uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&data)), 0)
	if h == ^uintptr(0) {
		return nil
	}
	defer syscall.FindClose(syscall.Handle(h))
	var out []string
	for {
		name := syscall.UTF16ToString(data.Name[:])
		if name != "::$DATA" {
			out = append(out, Clip(name, 200))
		}
		if len(out) >= 16 {
			break
		}
		if r, _, _ := procFindNextStreamW.Call(h, uintptr(unsafe.Pointer(&data))); r == 0 {
			break
		}
	}
	return out
}

// CollectFiles walks the drop locations and records recent executables and scripts.
func CollectFiles(c *Ctx) (*Result, error) {
	out := &Files{Items: []FileItem{}}
	budget := time.Duration(c.Opts.ScanSeconds) * time.Second
	if budget <= 0 {
		budget = 45 * time.Second
	}
	deadline := time.Now().Add(budget)
	var cands []FileItem
	var denied []string
	for _, root := range scanRoots() {
		if c.Err() != nil || !time.Now().Before(deadline) {
			out.Partial = true
			break
		}
		start, perRoot := len(cands), 500
		entries, complete, err := WalkTree(c, root.path, WalkOpts{Depth: root.depth, MaxEntries: root.max}, func(p string, d os.DirEntry) error {
			if len(cands)-start >= perRoot {
				return errStopWalk
			}
			if it, ok := candidateFile(c, p, d, root.kind); ok {
				cands = append(cands, it)
			}
			return nil
		})
		out.Entries += entries
		if err != nil && !os.IsNotExist(err) {
			denied = append(denied, root.path)
		} else if !complete {
			out.Partial = true
		}
		if st, err := os.Stat(root.path); err == nil && st.IsDir() {
			out.Roots = append(out.Roots, root.path)
		}
	}
	if len(denied) > 0 {
		// Other users' profiles are closed to a standard user; one line says so.
		c.Skip("文件扫描", fmt.Sprintf("%d 个目录无权访问(如 %s)", len(denied), strings.Join(denied[:min(len(denied), 3)], "、")))
	}
	created := func(it FileItem) time.Time {
		if it.Ctime != nil {
			return *it.Ctime
		}
		return time.Time{}
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].Score != cands[j].Score {
			return cands[i].Score < cands[j].Score
		}
		return created(cands[i]).After(created(cands[j]))
	})
	if len(cands) > 500 {
		cands, out.Partial = cands[:500], true
	}

	hashBudget, sigBudget := 250, 200
	sigDeadline := time.Now().Add(15 * time.Second)
	for i := range cands {
		if i >= 300 {
			break
		}
		it := &cands[i]
		for _, s := range fileStreams(it.Path) {
			// Zone.Identifier and SmartScreen are the marks Windows puts on
			// downloaded files; any other named stream is unusual.
			if low := strings.ToLower(s); strings.HasPrefix(low, ":zone.identifier") || strings.HasPrefix(low, ":smartscreen") {
				it.Reasons = append(it.Reasons, "downloaded")
			} else {
				it.ADS = append(it.ADS, s)
			}
		}
		if len(it.ADS) > 0 {
			it.Reasons = append(it.Reasons, "ads")
		}
		if hashBudget > 0 && it.Size <= 128<<20 {
			if h, err := HashFile(it.Path, 128<<20); err == nil {
				it.Hash, hashBudget = h, hashBudget-1
			}
		}
		if sigBudget > 0 && time.Now().Before(sigDeadline) && binaryExts[strings.ToLower(filepath.Ext(it.Path))] {
			it.Signed, it.Signer = Signature(it.Path)
			sigBudget--
			switch it.Signed {
			case SigUnsigned:
				it.Reasons = append(it.Reasons, "unsigned_exec")
			case SigUntrusted, SigModified:
				it.Reasons = append(it.Reasons, "untrusted_sig")
			}
		}
	}
	out.Items = cands
	return ModuleResult("files", "files.json", out, nil), nil
}

//go:build linux

package collect

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// hijackNames are commands the distribution always keeps in /usr/bin or
// /usr/sbin. A file of that name in a directory the shell searches first
// (/usr/local/bin) or deeper in the library path takes over the command.
// Interpreters and containers are left out: administrators do install those
// under /usr/local themselves.
var hijackNames = map[string]bool{
	"ls": true, "cat": true, "ps": true, "top": true, "netstat": true, "ss": true, "ip": true, "ifconfig": true, "find": true,
	"grep": true, "egrep": true, "ssh": true, "sshd": true, "scp": true, "sftp": true, "sudo": true, "su": true, "sudoedit": true,
	"passwd": true, "useradd": true, "usermod": true, "userdel": true, "crontab": true, "systemctl": true, "service": true,
	"ping": true, "curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true, "bash": true, "sh": true, "dash": true,
	"who": true, "w": true, "last": true, "lastlog": true, "id": true, "uname": true, "env": true, "df": true, "du": true,
	"free": true, "kill": true, "pkill": true, "killall": true, "pidof": true, "sleep": true, "touch": true, "mkdir": true,
	"rm": true, "cp": true, "mv": true, "chmod": true, "chown": true, "date": true, "head": true, "tail": true, "less": true,
	"tar": true, "gzip": true, "gunzip": true, "zip": true, "unzip": true, "mount": true, "umount": true, "iptables": true,
	"nft": true, "journalctl": true, "traceroute": true, "dig": true, "nslookup": true, "host": true, "hostname": true,
}

var hijackDirs = map[string]bool{
	"/usr/local/bin": true, "/usr/local/sbin": true, "/usr/local/lib": true, "/usr/lib": true, "/usr/lib64": true, "/lib": true,
	"/lib64": true, "/usr/libexec": true, "/usr/lib/systemd": true, "/etc": true, "/etc/cron.d": true,
}

// systemScanRoots are the trees where only the administrator and the package
// manager should ever write a program.
var systemScanRoots = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/local/lib",
	"/usr/lib", "/usr/lib64", "/lib", "/lib64", "/usr/libexec", "/boot", "/etc/systemd", "/etc/init.d", "/etc/cron.d",
	"/etc/profile.d", "/etc/udev/rules.d", "/etc/ld.so.conf.d"}

// scratchRoots can be written by every local user.
var scratchRoots = []string{"/tmp", "/var/tmp", "/dev/shm"}

// CollectFiles looks for dropped programs in the scratch directories, and in
// the system directories for programs that should not be there: unknown
// setuid binaries, hidden ones, recently written ones that no package owns,
// and names placed to take over a system command.
func CollectFiles(c *Ctx) (*Result, error) {
	// /bin -> usr/bin and /lib -> usr/lib on merged-usr systems: walking both
	// spellings scans everything twice and loses the package-ownership match
	// for the symlinked copy (dpkg records /usr/bin/...).
	sysRoots := make([]string, 0, len(systemScanRoots))
	for _, r := range systemScanRoots {
		if fi, err := os.Lstat(r); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		sysRoots = append(sysRoots, r)
	}
	res := &Files{Roots: append(append([]string{}, scratchRoots...), sysRoots...)}
	scan, cancel := context.WithTimeout(c, time.Duration(c.Opts.ScanSeconds)*time.Second)
	defer cancel()
	owned := packageOwned(scan)
	seen := map[string]bool{}
	var items []FileItem
	canonical := func(path string) string {
		if real, err := filepath.EvalSymlinks(path); err == nil {
			return real
		}
		return path
	}
	add := func(path string, e os.DirEntry, reasons []string) {
		key := canonical(path)
		if seen[key] || len(seen) >= 4000 {
			return
		}
		info, err := e.Info()
		if err != nil {
			return
		}
		seen[key] = true
		mtime, ctime := FileTimes(e)
		items = append(items, FileItem{Path: path, Size: info.Size(), Mtime: TimePtr(mtime), Ctime: TimePtr(ctime),
			Reasons: Uniq(reasons, 0), Score: flagScore(FileReasons, reasons)})
	}
	scanRoot := func(root string, opts WalkOpts, judge func(string, os.DirEntry) []string) {
		entries, complete, err := WalkTree(scan, root, opts, func(path string, e os.DirEntry) error {
			if !e.IsDir() {
				if reasons := judge(path, e); len(reasons) > 0 {
					add(path, e, reasons)
				}
			}
			return nil
		})
		res.Entries += entries
		if err != nil && !os.IsNotExist(err) && root != "/dev" {
			c.Skip("目录扫描 "+root, ErrText(err))
		}
		if !complete {
			res.Partial = true
			if scan.Err() != nil {
				c.Skip("目录扫描", "时间预算用尽，未扫描完 "+root+" 及其后的目录")
			}
		}
	}
	for _, root := range scratchRoots {
		scanRoot(root, WalkOpts{Depth: 14, MaxEntries: 200000}, scratchReasons)
		if scan.Err() != nil {
			break
		}
	}
	for _, root := range sysRoots {
		if scan.Err() != nil {
			res.Partial = true
			c.Skip("系统目录扫描", "时间预算用尽，"+root+" 及其后的目录未扫描")
			break
		}
		scanRoot(root, WalkOpts{Depth: 8, MaxEntries: 400000}, func(path string, e os.DirEntry) []string {
			return systemReasons(path, e, c, owned)
		})
	}
	if scan.Err() == nil {
		// /dev holds device nodes and nothing else: a plain file there is out of place.
		scanRoot("/dev", WalkOpts{Depth: 1, MaxEntries: 5000}, devReasons)
		scanRoot("/etc", WalkOpts{Depth: 2, MaxEntries: 60000}, func(path string, e os.DirEntry) []string {
			return systemReasons(path, e, c, owned)
		})
		// A hidden directory at the filesystem root (/.backdoor) is not part of
		// any distribution: look inside whatever dots are there.
		if ents, err := os.ReadDir("/"); err == nil {
			for _, e := range ents {
				if e.IsDir() && strings.HasPrefix(e.Name(), ".") && e.Name() != ".dockerenv" {
					root := filepath.Join("/", e.Name())
					res.Roots = append(res.Roots, root)
					scanRoot(root, WalkOpts{Depth: 4, MaxEntries: 20000}, scratchReasons)
				}
			}
		}
	}

	sort.SliceStable(items, func(i, j int) bool { return items[i].Score > items[j].Score })
	if len(items) > 500 {
		res.Partial = true
		items = items[:500]
	}
	hashed := 0
	for i := range items {
		if items[i].Score < 25 || hashed >= 250 || items[i].Size > 100<<20 {
			continue
		}
		hashed++
		items[i].Hash, _ = HashFile(items[i].Path, 100<<20)
	}
	res.Items = items
	return ModuleResult("files", "files.json", res, nil), nil
}

// fileKind reads the first bytes of a file: an ELF image or a script.
func fileKind(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	var b [4]byte
	n, _ := f.Read(b[:])
	if n == 4 && b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F' {
		return "elf"
	}
	if n >= 2 && b[0] == '#' && b[1] == '!' {
		return "script"
	}
	return ""
}

// fileSetuid reports whether a file has the setuid or setgid bit. Go keeps
// these in os.FileMode's high bits (os.ModeSetuid / os.ModeSetgid), not in the
// permission bits: testing mode&06000 would match every 0600/0640/0750 file.
func fileSetuid(m os.FileMode) bool {
	return m&os.ModeSetuid != 0 || m&os.ModeSetgid != 0
}

// scratchReasons judges a file below /tmp, /var/tmp or /dev/shm.
func scratchReasons(path string, e os.DirEntry) []string {
	info, err := e.Info()
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	kind, hidden := fileKind(path), strings.HasPrefix(e.Name(), ".") || HiddenLinuxPath(path)
	executable := info.Mode()&0111 != 0 || fileSetuid(info.Mode())
	if kind == "" && !executable && !(hidden && info.Size() >= 64<<10) {
		return nil // an ordinary data file, or a small hidden one
	}
	var r []string
	inScratch := TempLinuxPath(path)
	switch {
	case kind == "script" && inScratch:
		r = append(r, "script_in_temp")
	case kind == "script" && hidden:
		r = append(r, "script_hidden_dir")
	case kind == "elf" || executable:
		if inScratch {
			r = append(r, "temp_exec")
		} else if hidden {
			r = append(r, "hidden_exec")
		}
	}
	if hidden {
		r = append(r, "hidden_name")
	}
	if fileSetuid(info.Mode()) {
		r = append(r, "suid_unknown")
	}
	return r
}

// systemReasons judges a file in a system directory.
func systemReasons(path string, e os.DirEntry, c *Ctx, owned map[string]bool) []string {
	info, err := e.Info()
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	mode := info.Mode()
	exe := mode&0111 != 0
	suid := fileSetuid(mode)
	hidden := HiddenLinuxPath(path)
	if !exe && !suid && !hidden {
		return nil // a data file
	}
	mtime, ctime := FileTimes(e)
	recent := c.InWindow(ctime) || c.InWindow(mtime)
	var r []string
	// A setuid program the package manager installed is the distribution's
	// business (Kali ships dozens: kismet helpers, ssh-agent, plocate, ...);
	// only one that no package owns is worth a flag.
	if suid && !SUIDWhitelisted(path) && (owned == nil || !owned[path]) {
		r = append(r, "suid_unknown")
	}
	kind := fileKind(path)
	if hidden && (exe || kind != "") {
		r = append(r, "hidden_system_dir")
		if strings.HasPrefix(e.Name(), ".") {
			r = append(r, "hidden_name")
		}
	}
	if exe && mode&0002 != 0 {
		r = append(r, "world_writable")
	}
	if kind == "elf" && recent {
		switch {
		case owned == nil:
			r = append(r, "recent_vendor_binary")
		case !owned[path]:
			r = append(r, "recent_system_binary")
		}
	}
	// A shell script dropped into a system directory is not packaging: the
	// distribution ships its scripts through the package manager.
	if kind == "script" && recent && (owned == nil || !owned[path]) {
		r = append(r, "script_in_system_dir")
	}
	name := strings.ToLower(e.Name())
	if exe && hijackNames[name] && hijackDirs[filepath.Dir(path)] && (owned == nil || !owned[path] || recent) {
		r = append(r, "lookalike_command")
	}
	if len(r) == 1 && r[0] == "recent_vendor_binary" {
		return nil // package updates write these all the time; nothing to compare against
	}
	return r
}

// devReasons judges a regular file directly inside /dev.
func devReasons(path string, e os.DirEntry) []string {
	info, err := e.Info()
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	kind := fileKind(path)
	executable := info.Mode()&0111 != 0
	hidden := strings.HasPrefix(e.Name(), ".") || hiddenParent(path)
	if !executable && kind == "" && !(hidden && info.Size() >= 64<<10) {
		return nil
	}
	r := []string{"hidden_system_dir"}
	if kind == "elf" || executable || kind == "script" {
		r = append(r, "temp_exec")
	}
	return r
}

// hiddenParent reports a regular file below a dot directory in /dev, such as
// /dev/.x/agent, where scratchReasons already covers /dev/shm.
func hiddenParent(path string) bool {
	dir := filepath.Dir(path)
	return dir != "/dev" && !strings.HasPrefix(dir, "/dev/shm") && strings.HasPrefix(filepath.Base(dir), ".")
}

// packageOwned lists every path the package manager installed, so that a
// program in a system directory can be told from an intruder's. nil means the
// host's package manager is unknown to ertrace and nothing is compared.
func packageOwned(ctx context.Context) map[string]bool {
	const maxOwned = 800000
	set := map[string]bool{}
	full := func() bool { return ctx.Err() != nil || len(set) >= maxOwned }
	if fileExists("/var/lib/dpkg/info") {
		names, _ := filepath.Glob("/var/lib/dpkg/info/*.list")
		for _, name := range names {
			if full() {
				return nil
			}
			_, _ = fileLines(ctx, name, func(line string) {
				if line = strings.TrimSpace(line); line != "" && len(set) < maxOwned {
					set[line] = true
				}
			})
		}
		return set
	}
	if _, ok := SystemTool("rpm"); ok {
		if out, ok := runTool(ctx, "rpm", []string{"-qla"}, 64<<20); ok {
			for _, line := range strings.Split(out, "\n") {
				if line = strings.TrimSpace(line); line != "" && len(set) < maxOwned {
					set[line] = true
				}
			}
			return set
		}
	}
	return nil
}

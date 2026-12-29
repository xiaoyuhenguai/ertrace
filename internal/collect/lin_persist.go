//go:build linux

package collect

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	reUdevCommand = regexp.MustCompile(`\b(?:RUN|PROGRAM|IMPORT\{program\})\s*(?:\+=|=)\s*(.*)$`)
	reQuoted      = regexp.MustCompile(`"([^"]*)"`)
	reXDGField    = regexp.MustCompile(`%[fFuUdDnNickvm]`)
)

// CollectPersistence reads every place Linux starts programs from on boot or
// on a schedule, plus the hooks that run inside other programs (a preloaded
// library, a udev rule, a forced SSH command).
func CollectPersistence(c *Ctx) (*Result, error) {
	ps := &Persistence{}
	var fs []Finding
	w := &persistScan{c: c, ps: ps, fs: &fs}
	w.systemd()
	w.cron()
	w.at()
	w.rcScripts()
	w.shellRC()
	w.dynamicLoader()
	w.udev()
	w.xdgAutostart()
	w.sshKeys()
	return ModuleResult("persistence", "persistence.json", ps, fs), nil
}

type persistScan struct {
	c  *Ctx
	ps *Persistence
	fs *[]Finding
}

const maxPersistItems = 3000

func (w *persistScan) add(it Persist) {
	if len(w.ps.Items) < maxPersistItems {
		w.ps.Items = append(w.ps.Items, it)
	}
}

func (w *persistScan) finding(cat, title, detail string, sev Severity, conf Confidence, location string) {
	*w.fs = append(*w.fs, Finding{Module: "persistence", Category: cat, Title: title, Detail: Clip(detail, 600),
		Severity: sev, Confidence: conf, Score: sev.Rank() * 18, Subjects: []string{location}})
}

// flags names what is wrong with an entry that runs cmd against target.
// scratch is the trait used when the target lives in a scratch or hidden
// directory, since each mechanism has its own wording for it.
func (w *persistScan) flags(cmd, target, scratch string, recent bool) []string {
	var fl []string
	if target != "" && oddPath(target) || oddCommandPath(cmd) {
		fl = append(fl, scratch)
	}
	if scriptRisk(cmd) >= 40 {
		fl = append(fl, "risky_command")
	}
	if recent {
		fl = append(fl, "recent")
	}
	return fl
}

// scriptFlags judges a whole program file the way a script may be judged: a
// script talks about /tmp all day (cleaning it), so only what it runs from
// there counts, next to the strong indicators.
func scriptFlags(text, scratch string) []string {
	var fl []string
	if scriptRunsOddPath(text) {
		fl = append(fl, scratch)
	}
	if scriptRisk(text) >= 40 {
		fl = append(fl, "risky_command")
	}
	return fl
}

// ---------------------------------------------------------------------------
// systemd

var unitKinds = map[string]string{
	".service": "systemd", ".timer": "systemd_timer", ".socket": "systemd_socket", ".path": "systemd_path", ".mount": "systemd_mount",
}

func (w *persistScan) systemd() {
	c := w.c
	type unitDir struct {
		dir   string
		admin bool // where the administrator, or malware, puts units
	}
	dirs := []unitDir{{"/etc/systemd/system", true}, {"/run/systemd/system", true}, {"/usr/local/lib/systemd/system", true},
		{"/usr/lib/systemd/system", false}, {"/lib/systemd/system", false}, {"/usr/lib/systemd/user", false}}
	if c.Opts.Privileged {
		dirs = append(dirs, unitDir{"/root/.config/systemd/user", true})
	}
	for _, pattern := range []string{"/home/*/.config/systemd/user", "/run/user/*/systemd/user"} {
		if homes, _ := filepath.Glob(pattern); len(homes) > 0 {
			for _, h := range homes {
				dirs = append(dirs, unitDir{h, true})
			}
		}
	}
	active := activeUnits(c)
	for _, d := range dirs {
		if c.Err() != nil {
			return
		}
		_, _, _ = WalkTree(c, d.dir, WalkOpts{Depth: 2, MaxEntries: 8000}, func(path string, e os.DirEntry) error {
			if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
				return nil
			}
			text, _ := ReadFileCap(path, 256<<10)
			if len(text) == 0 {
				return nil
			}
			name, ext := e.Name(), strings.ToLower(filepath.Ext(e.Name()))
			mtime := fileMtime(path)
			recent := mtime != nil && c.InWindow(*mtime)
			parent := filepath.Base(filepath.Dir(path))
			if strings.HasSuffix(parent, ".d") && ext == ".conf" {
				w.unitDropIn(path, strings.TrimSuffix(parent, ".d"), string(text), mtime, recent, active, d.admin)
				return nil
			}
			kind := unitKinds[ext]
			if kind == "" {
				return nil
			}
			w.unit(path, name, kind, string(text), mtime, recent, active, d.admin)
			return nil
		})
	}
}

func (w *persistScan) unit(path, name, kind, text string, mtime *time.Time, recent bool, active map[string]bool, admin bool) {
	u := ParseSystemdUnit(text)
	cmd := strings.Join(u.ExecStart, " ; ")
	prog, _ := ExecProgram(firstOf(u.ExecStart))
	if prog != "" && !strings.HasPrefix(prog, "/") && u.WorkingDir != "" && strings.HasPrefix(u.WorkingDir, "/") {
		prog = u.WorkingDir + "/" + prog
	}
	state := "static"
	switch {
	case active[name]:
		state = "running"
	case unitEnabled(name):
		state = "enabled"
	case u.HasInstall:
		state = "disabled"
	}
	fl := w.flags(cmd, prog, "systemd_temp", recent)
	if admin && prog != "" && strings.HasPrefix(prog, "/") && !strings.ContainsAny(prog, "$%") && !fileExists(prog) {
		fl = append(fl, "missing_target")
	}
	if (u.User == "" || u.User == "root") && (strings.HasPrefix(prog, "/home/") || strings.HasPrefix(prog, "/root/")) {
		fl = append(fl, "writable_target")
	}
	if !admin {
		if fl = withoutRecent(fl); len(fl) == 0 {
			return // the distribution's own units are listed only when something is off
		}
	}
	it := Persist{Kind: kind, Location: path, Name: name, Command: Clip(strings.Join(u.ExecStart, " ; "), 400), Target: prog,
		User: u.User, State: state, Mtime: fileMtime(prog), KeyTime: mtime, Flags: fl}
	switch kind {
	case "systemd_timer":
		it.Command = Clip(TrimSpaceJoin(u.OnCalendar, u.AfterBoot, "→ "+strings.TrimSuffix(name, ".timer")+".service"), 300)
	case "systemd_socket", "systemd_path":
		it.Command = Clip(TrimSpaceJoin(strings.Join(u.Listen, " "), it.Command), 300)
	}
	w.add(it)
}

func (w *persistScan) unitDropIn(path, unit, text string, mtime *time.Time, recent bool, active map[string]bool, admin bool) {
	u := ParseSystemdUnit(text)
	if len(u.ExecStart) == 0 && len(u.ExecStop) == 0 && len(u.ExecStartPre) == 0 {
		return
	}
	cmd := strings.Join(append(append([]string{}, u.ExecStartPre...), u.ExecStart...), " ; ")
	prog, _ := ExecProgram(firstOf(u.ExecStart))
	fl := append([]string{"systemd_dropin"}, w.flags(cmd, prog, "systemd_temp", recent)...)
	if !admin {
		// A distribution drop-in is normal packaging; report it only when the
		// command or the target actually looks wrong.
		if fl = withoutRecent(fl); len(fl) == 1 { // only the bare systemd_dropin flag
			return
		}
	}
	w.add(Persist{Kind: "systemd_dropin", Location: path, Name: unit, Command: Clip(cmd, 400), Target: prog, User: u.User,
		State: map[bool]string{true: "running", false: "loaded"}[active[unit]], KeyTime: mtime, Flags: fl})
}

// unitEnabled reports a "wants" symlink in /etc/systemd/system, which is how
// systemd records that a unit should start with its target.
func unitEnabled(name string) bool {
	matches, _ := filepath.Glob("/etc/systemd/system/*" + ".wants/" + name)
	return len(matches) > 0
}

// webPersistTargets are document-root trees where a cron entry has no business
// executing scripts from.
var webPersistTargets = []string{"/var/www/", "/usr/share/nginx/html/", "/usr/local/nginx/html/",
	"/srv/http/", "/www/wwwroot/", "/home/wwwroot/", "/var/www/html/"}

func webPersistTarget(p string) bool {
	for _, d := range webPersistTargets {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// cron and at

func (w *persistScan) cron() {
	c := w.c
	type src struct {
		path     string
		withUser bool
		user     string
	}
	var srcs []src
	if fileExists("/etc/crontab") {
		srcs = append(srcs, src{"/etc/crontab", true, ""})
	}
	for _, d := range []string{"/etc/cron.d", "/var/spool/cron/crontabs", "/var/spool/cron"} {
		names, _ := filepath.Glob(d + "/*")
		sort.Strings(names)
		for _, name := range names {
			base := filepath.Base(name)
			if st, err := os.Stat(name); err != nil || st.IsDir() || strings.HasPrefix(base, ".") || strings.HasSuffix(base, "~") {
				continue
			}
			if d == "/var/spool/cron" && (base == "lastrun" || base == "at" || base == "atjobs") {
				continue
			}
			srcs = append(srcs, src{name, d == "/etc/cron.d", base})
		}
	}
	denied := 0
	for _, s := range srcs {
		b, err := ReadFileCap(s.path, 512<<10)
		if err != nil {
			if os.IsPermission(err) {
				denied++
			} else if s.path == "/etc/crontab" {
				c.Skip("计划任务 /etc/crontab", ErrText(err))
			}
			continue
		}
		mtime := fileMtime(s.path)
		recent := mtime != nil && c.InWindow(*mtime)
		for _, line := range linesOf(string(b)) {
			e, ok := ParseCronLine(line, s.withUser)
			if !ok {
				continue
			}
			who := s.user
			if s.withUser {
				who = e.User
			}
			target := shellProgram(e.Command)
			if !strings.HasPrefix(target, "/") {
				target = "" // a bare name is resolved through PATH at run time
			}
			fl := w.flags(e.Command, target, "cron_temp", recent)
			if webPersistTarget(target) {
				// A cron entry launching a script from the web root is the
				// classic shape of webshell persistence; dotfile zones under
				// /var/www are excluded from HiddenLinuxPath, so flag it here.
				fl = append(fl, "cron_webroot")
			}
			w.add(Persist{Kind: "cron", Location: s.path, Name: who, Command: Clip(e.Schedule+" "+e.Command, 400), Target: target,
				User: who, State: "scheduled", KeyTime: mtime, Flags: fl})
		}
	}
	if denied > 0 {
		c.Skip("用户 crontab", "权限不足，无法读取其他用户的计划任务（建议以 root 运行）")
	}

	for _, d := range []string{"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"} {
		_, _, _ = WalkTree(c, d, WalkOpts{Depth: 1, MaxEntries: 500}, func(path string, e os.DirEntry) error {
			if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
				return nil
			}
			info, err := e.Info()
			if err != nil || info.Mode()&0111 == 0 {
				return nil
			}
			text, _ := ReadFileCap(path, 128<<10)
			if len(text) == 0 {
				return nil
			}
			mtime := fileMtime(path)
			recent := mtime != nil && c.InWindow(*mtime)
			var fl []string
			fl = append(fl, scriptFlags(string(text), "risky_command")...)
			if HiddenLinuxPath(path) {
				fl = append(fl, "cron_temp")
			}
			if owner := fileOwner(path); owner > 0 {
				fl = append(fl, "writable_target")
			}
			if recent {
				fl = append(fl, "recent")
			}
			if len(fl) > 0 {
				w.add(Persist{Kind: "cron_script", Location: path, Name: filepath.Base(path), Command: Clip(scriptBody(string(text)), 300),
					Target: path, User: "root", State: "scheduled", KeyTime: mtime, Flags: fl})
			}
			return nil
		})
	}
}

func (w *persistScan) at() {
	for _, d := range []string{"/var/spool/cron/atjobs", "/var/spool/at"} {
		names, _ := filepath.Glob(d + "/*")
		for _, name := range names {
			base := filepath.Base(name)
			if strings.HasPrefix(base, ".") || base == "spool" || base == "atjobs" {
				continue
			}
			b, err := ReadFileCap(name, 128<<10)
			if err != nil {
				w.c.Skip("at 任务 "+name, ErrText(err))
				continue
			}
			cmd := scriptBody(string(b))
			target := shellProgram(cmd)
			if !strings.HasPrefix(target, "/") {
				target = ""
			}
			mtime := fileMtime(name)
			w.add(Persist{Kind: "at", Location: name, Name: base, Command: Clip(cmd, 400), Target: target, State: "queued",
				KeyTime: mtime, Flags: w.flags(cmd, target, "temp_target", mtime != nil && w.c.InWindow(*mtime))})
		}
	}
}

// ---------------------------------------------------------------------------
// boot scripts and shell start-up files

func (w *persistScan) rcScripts() {
	c := w.c
	for _, f := range []string{"/etc/rc.local", "/etc/rc.d/rc.local", "/etc/init.d/rc.local"} {
		text, err := ReadFileCap(f, 128<<10)
		if err != nil {
			continue
		}
		mtime := fileMtime(f)
		recent := mtime != nil && c.InWindow(*mtime)
		body := scriptBody(string(text))
		fl := w.flags(body, "", "rc_download", recent)
		for i := range fl {
			if fl[i] == "risky_command" {
				fl[i] = "rc_download"
			}
		}
		// A start-up script that did not ship with the distribution is itself a finding.
		if len(fl) > 0 {
			w.add(Persist{Kind: "rc_local", Location: f, Name: "rc.local", Command: Clip(body, 400), State: "boot", KeyTime: mtime, Flags: fl})
		}
	}
	_, _, _ = WalkTree(c, "/etc/init.d", WalkOpts{Depth: 1, MaxEntries: 800}, func(path string, e os.DirEntry) error {
		if e.IsDir() {
			return nil
		}
		text, _ := ReadFileCap(path, 128<<10)
		if len(text) == 0 {
			return nil
		}
		mtime := fileMtime(path)
		fl := scriptFlags(string(text), "temp_target")
		if owner := fileOwner(path); owner > 0 {
			fl = append(fl, "writable_target")
		}
		if fl = withoutRecent(fl); len(fl) > 0 {
			w.add(Persist{Kind: "init_script", Location: path, Name: filepath.Base(path), Command: Clip(scriptBody(string(text)), 300),
				Target: path, State: "boot", KeyTime: mtime, Flags: fl})
		}
		return nil
	})
}

func (w *persistScan) shellRC() {
	c := w.c
	var files []string
	for _, f := range []string{"/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/bash.bashrc.local", "/etc/environment",
		"/etc/zsh/zshenv", "/etc/zsh/zprofile", "/etc/zsh/zshrc", "/etc/fish/config.fish"} {
		if fileExists(f) {
			files = append(files, f)
		}
	}
	if names, _ := filepath.Glob("/etc/profile.d/*"); len(names) > 0 {
		files = append(files, names...)
	}
	homes := []string{}
	if c.Opts.Privileged {
		homes = append(homes, "/root")
	}
	if hs, _ := filepath.Glob("/home/*"); len(hs) > 0 {
		homes = append(homes, hs...)
	}
	for _, h := range homes {
		for _, f := range []string{".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv"} {
			if p := h + "/" + f; fileExists(p) {
				files = append(files, p)
			}
		}
	}
	for _, f := range files {
		if c.Err() != nil {
			return
		}
		text, err := ReadFileCap(f, 512<<10)
		if err != nil {
			continue
		}
		var bad []string
		for _, line := range linesOf(string(text)) {
			t := strings.TrimSpace(line)
			if t == "" || t[0] == '#' {
				continue
			}
			if len(w.flags(t, "", "temp_target", false)) > 0 {
				bad = append(bad, Clip(t, 200))
				if len(bad) >= 12 {
					break
				}
			}
		}
		if len(bad) == 0 {
			continue
		}
		mtime := fileMtime(f)
		fl := w.flags(strings.Join(bad, "\n"), "", "temp_target", mtime != nil && c.InWindow(*mtime))
		w.add(Persist{Kind: "shell_rc", Location: f, Name: filepath.Base(f), Command: strings.Join(bad, " ⏎ "), State: "sourced",
			User: rcOwner(f), KeyTime: mtime, Flags: fl})
	}
}

// rcOwner names the account a start-up file belongs to.
func rcOwner(f string) string {
	if f == "/root" || strings.HasPrefix(f, "/root/") {
		return "root"
	}
	if rest, ok := strings.CutPrefix(f, "/home/"); ok {
		return rest[:strings.IndexByte(rest+"/", '/')]
	}
	return "system"
}

// ---------------------------------------------------------------------------
// hooks inside other programs

func (w *persistScan) dynamicLoader() {
	c := w.c
	if libs := string(procRead("/etc/ld.so.preload", 65536)); strings.TrimSpace(libs) != "" {
		var loaded []string
		for _, line := range linesOf(libs) {
			if before, _, found := strings.Cut(line, "#"); found {
				line = before
			}
			for _, lib := range strings.Fields(line) {
				loaded = append(loaded, lib)
			}
		}
		for _, lib := range loaded {
			fl := []string{"ld_preload_file"}
			if strings.HasPrefix(lib, "/usr/lib") || strings.HasPrefix(lib, "/lib") || strings.HasPrefix(lib, "/usr/local/lib") || strings.HasPrefix(lib, "/usr/lib64") {
				fl[0] = "ld_preload_system"
			}
			if !fileExists(lib) {
				fl = append(fl, "missing_target")
			} else if mtime := fileMtime(lib); mtime != nil && c.InWindow(*mtime) {
				fl = append(fl, "recent")
			}
			w.add(Persist{Kind: "ld_preload", Location: "/etc/ld.so.preload", Name: lib, Command: lib, Target: lib, State: "active",
				KeyTime: fileMtime("/etc/ld.so.preload"), Mtime: fileMtime(lib), Flags: fl})
		}
		w.finding(CatPersistence, "/etc/ld.so.preload 配置了全局预加载库", "每个动态链接的程序启动时都会先加载: "+Clip(strings.Join(loaded, " "), 300),
			SevHigh, ConfHigh, "/etc/ld.so.preload")
	}
	if names, _ := filepath.Glob("/etc/ld.so.conf.d/*.conf"); len(names) > 0 {
		for _, name := range names {
			text, err := ReadFileCap(name, 65536)
			if err != nil {
				continue
			}
			for _, line := range linesOf(string(text)) {
				t := strings.TrimSpace(line)
				if t == "" || t[0] == '#' || !strings.HasPrefix(t, "/") {
					continue
				}
				if TempLinuxPath(t) || HiddenLinuxPath(t) || strings.HasPrefix(t, "/home/") || strings.HasPrefix(t, "/root/") {
					mtime := fileMtime(name)
					w.add(Persist{Kind: "ld_path", Location: name, Name: filepath.Base(name), Command: t, Target: t, State: "active",
						KeyTime: mtime, Flags: append([]string{"hijack"}, w.flags("", t, "temp_target", mtime != nil && c.InWindow(*mtime))...)})
				}
			}
		}
	}
}

func (w *persistScan) udev() {
	c := w.c
	for _, d := range []string{"/etc/udev/rules.d", "/usr/lib/udev/rules.d", "/lib/udev/rules.d"} {
		names, _ := filepath.Glob(d + "/*.rules")
		sort.Strings(names)
		for _, name := range names {
			if c.Err() != nil {
				return
			}
			text, err := ReadFileCap(name, 512<<10)
			if err != nil {
				continue
			}
			var cmds []string
			for _, line := range linesOf(string(text)) {
				line = strings.TrimSpace(line)
				if line == "" || line[0] == '#' {
					continue
				}
				if m := reUdevCommand.FindStringSubmatch(line); m != nil {
					if q := reQuoted.FindAllStringSubmatch(m[1], -1); len(q) > 0 {
						cmds = append(cmds, q[len(q)-1][1])
					}
				}
			}
			if len(cmds) == 0 {
				continue
			}
			cmd := strings.Join(cmds, " ; ")
			target := shellProgram(cmds[0])
			if !strings.HasPrefix(target, "/") {
				target = ""
			}
			mtime := fileMtime(name)
			fl := w.flags(cmd, target, "temp_target", mtime != nil && c.InWindow(*mtime))
			if strings.HasPrefix(d, "/usr/") || strings.HasPrefix(d, "/lib/") {
				if fl = withoutRecent(fl); len(fl) == 0 {
					continue // the distribution's own rules run only when something is off
				}
			}
			w.add(Persist{Kind: "udev_rule", Location: name, Name: filepath.Base(name), Command: Clip(cmd, 400), Target: target,
				State: "active", KeyTime: mtime, Flags: fl})
		}
	}
}

func (w *persistScan) xdgAutostart() {
	c := w.c
	var dirs []string
	if fileExists("/etc/xdg/autostart") {
		dirs = append(dirs, "/etc/xdg/autostart")
	}
	if c.Opts.Privileged && fileExists("/root/.config/autostart") {
		dirs = append(dirs, "/root/.config/autostart")
	}
	if homes, _ := filepath.Glob("/home/*/.config/autostart"); len(homes) > 0 {
		dirs = append(dirs, homes...)
	}
	for _, d := range dirs {
		names, _ := filepath.Glob(d + "/*.desktop")
		for _, name := range names {
			if c.Err() != nil {
				return
			}
			text, err := ReadFileCap(name, 65536)
			if err != nil {
				continue
			}
			_, exec, hidden := ParseXDGDesktop(string(text))
			if exec == "" || hidden {
				continue
			}
			cmd := reXDGField.ReplaceAllString(exec, "")
			target := shellProgram(cmd)
			if !strings.HasPrefix(target, "/") {
				target = ""
			}
			mtime := fileMtime(name)
			fl := w.flags(cmd, target, "startup_script", mtime != nil && c.InWindow(*mtime))
			if strings.HasPrefix(d, "/etc/") && len(fl) == 0 {
				continue
			}
			w.add(Persist{Kind: "xdg_autostart", Location: name, Name: filepath.Base(name), Command: Clip(cmd, 300), Target: target,
				User: rcOwner(name), State: "enabled", KeyTime: mtime, Flags: fl})
		}
	}
}

func (w *persistScan) sshKeys() {
	c := w.c
	conf := sshdConfig()
	type keyFile struct{ path, user, odd string }
	var files []keyFile
	addHome := func(home, user string) {
		for _, n := range []string{"authorized_keys", "authorized_keys2"} {
			if fileExists(home + "/.ssh/" + n) {
				files = append(files, keyFile{home + "/.ssh/" + n, user, ""})
			}
		}
	}
	if c.Opts.Privileged {
		addHome("/root", "root")
	}
	if hs, _ := filepath.Glob("/home/*"); len(hs) > 0 {
		for _, h := range hs {
			addHome(h, filepath.Base(h))
		}
	}
	for _, pattern := range conf.AuthorizedKeysFile {
		if ordinaryAuthorizedKeysFile(pattern) {
			continue
		}
		// "%h/.ssh/authorized_keys" is per home; an absolute path without a
		// token is one file shared by every user. Walking the homes added the
		// same file once per account (root, kali, support, ...).
		if strings.Contains(pattern, "%") {
			homes := []string{"/root"}
			if hs, _ := filepath.Glob("/home/*"); len(hs) > 0 {
				homes = append(homes, hs...)
			}
			for _, h := range homes {
				p := strings.ReplaceAll(pattern, "%h", h)
				if fileExists(p) {
					files = append(files, keyFile{p, filepath.Base(h), pattern})
				}
			}
			continue
		}
		if fileExists(pattern) {
			files = append(files, keyFile{pattern, "", pattern})
		}
	}
	denied := 0
	for _, kf := range files {
		text, err := ReadFileCap(kf.path, 1<<20)
		if err != nil {
			if kf.odd != "" {
				continue
			}
			if os.IsPermission(err) {
				denied++
			} else {
				c.Skip("SSH 公钥 "+kf.path, ErrText(err))
			}
			continue
		}
		var keys []string
		var fl []string
		for _, line := range linesOf(string(text)) {
			opts, typ, data, comment, ok := ParseAuthorizedKey(line)
			if !ok {
				continue
			}
			keys = append(keys, strings.TrimSpace(typ+" "+data+" "+comment))
			if riskyForcedCommand(forcedCommand(opts)) {
				fl = append(fl, "risky_command")
			}
		}
		if len(keys) == 0 {
			continue
		}
		mtime := fileMtime(kf.path)
		if mtime != nil && c.InWindow(*mtime) {
			fl = append(fl, "ssh_key_recent")
		}
		if kf.odd != "" {
			fl = append(fl, "ssh_authorized_keys_odd")
		}
		w.add(Persist{Kind: "ssh_key", Location: kf.path, Name: keyFileOwner(kf.user), Command: Clip(strings.Join(keys, " | "), 600),
			User: kf.user, State: "active", KeyTime: mtime, Flags: fl})
		if kf.user == "root" && len(*w.fs) < 200 {
			w.finding(CatPersistence, "root 可用 "+strconv.Itoa(len(keys))+" 把公钥直接登录",
				"持有对应私钥的人无需密码即可成为 root: "+Clip(strings.Join(keys, " | "), 400), SevInfo, ConfHigh, kf.path)
		}
	}
	if denied > 0 {
		c.Skip("SSH 公钥", "权限不足，无法读取其他用户的 authorized_keys（建议以 root 运行）")
	}
}

// ---------------------------------------------------------------------------
// small helpers

func firstOf(list []string) string {
	if len(list) > 0 {
		return list[0]
	}
	return ""
}

// keyFileOwner names the entry: "root authorized_keys" for a per-home file,
// "authorized_keys" for a shared path configured by AuthorizedKeysFile.
func keyFileOwner(user string) string {
	if user == "" {
		return "authorized_keys"
	}
	return user + " authorized_keys"
}

// riskyForcedCommand reports an authorized key restricted to something other
// than a program of the system.
func riskyForcedCommand(prog string) bool {
	return oddForcedCommand(prog) || strings.HasPrefix(prog, "/") && !fileExists(prog)
}

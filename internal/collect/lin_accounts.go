//go:build linux

package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// CollectSessions lists who is logged in right now, from /var/run/utmp, the
// record `who` prints. Names are never resolved (the tool is offline), so a
// session's origin becomes an address only when utmp holds an address. On
// systemd 254 and later utmp is no longer written by default; those hosts are
// read from /run/systemd/sessions instead.
func CollectSessions(c *Ctx) (*Result, error) {
	s := &Sessions{}
	var fs []Finding
	// The session ertrace itself runs in is the responder's, not an intruder's.
	selfIP := ""
	if f := strings.Fields(environValue(procRead("/proc/self/environ", 65536), "SSH_CONNECTION")); len(f) >= 4 {
		selfIP = f[0]
	}
	if f, err := os.Open("/var/run/utmp"); err == nil {
		_ = ParseWTMP(f, func(e WtmpEntry) error {
			if e.Type != utUserProcess || e.User == "" || len(s.Items) >= 200 {
				return nil
			}
			sess := Session{ID: len(s.Items) + 1, User: e.User, State: "logged_in", ClientName: Clip(e.Host, 80), ClientIP: ipStr(e.Host)}
			switch {
			case sess.ClientIP != "" && sess.ClientIP == selfIP:
				sess.Protocol = "self"
			case strings.HasPrefix(e.Line, "pts"):
				// A pseudo-terminal with an origin is what sshd, telnetd and the
				// like hand out; one without is a window opened at the console.
				if e.Host != "" && e.Host != "~" {
					sess.Protocol = "ssh"
				} else {
					sess.Protocol = "local"
				}
			case strings.HasPrefix(e.Line, "tty"):
				sess.Protocol = "console"
			case strings.HasPrefix(e.Line, ":"):
				sess.Protocol = "display"
			default:
				sess.Protocol = Clip(e.Line, 16)
			}
			s.Items = append(s.Items, sess)
			return nil
		})
		f.Close()
	} else if !os.IsNotExist(err) {
		c.Fail("当前登录会话 /var/run/utmp", err)
	}
	if len(s.Items) == 0 {
		s.readSystemdSessions()
	}
	if selfIP != "" {
		// The responder connects from this address: its session is not an
		// intruder's, whichever source (utmp or logind) listed it.
		for i := range s.Items {
			if s.Items[i].ClientIP == selfIP {
				s.Items[i].Protocol = "self"
			}
		}
		fs = append(fs, Finding{Module: "sessions", Category: CatEnvironment, Title: "本工具经 SSH 会话运行",
			Detail:   "本次采集通过 SSH 从 " + selfIP + " 发起（响应者的会话，不是入侵痕迹）。报告中其余的外部会话应与之对照。",
			Severity: SevInfo, Confidence: ConfHigh, Score: 0})
	}
	for i := range s.Items {
		if s.Items[i].ClientIP == "" || s.Items[i].Protocol == "self" {
			continue
		}
		sev, cat := SevMedium, CatInitialAccess
		if !IsExternalIPStr(s.Items[i].ClientIP) {
			sev, cat = SevLow, CatEnvironment
		}
		fs = append(fs, Finding{Module: "sessions", Category: cat, Title: "当前有来自 " + s.Items[i].ClientIP + " 的登录会话",
			Detail:   fmt.Sprintf("账号 %s 正通过 %s 登录，来源 %s", s.Items[i].User, s.Items[i].Protocol, s.Items[i].ClientName),
			Severity: sev, Confidence: ConfHigh, Score: 40, Subjects: []string{"user:" + s.Items[i].User}, IPs: []string{s.Items[i].ClientIP}})
	}
	return ModuleResult("sessions", "sessions.json", s, fs), nil
}

// readSystemdSessions lists the sessions systemd-logind keeps as one small
// KEY=VALUE file per session under /run/systemd/sessions.
func (s *Sessions) readSystemdSessions() {
	names, _ := filepath.Glob("/run/systemd/sessions/*")
	sort.Strings(names)
	for _, path := range names {
		if len(s.Items) >= 200 {
			return
		}
		b, err := ReadFileCap(path, 8192)
		if err != nil {
			continue
		}
		var user, host, tty string
		for _, line := range linesOf(string(b)) {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "USER":
				user = strings.TrimSpace(v)
			case "REMOTE_HOST":
				host = strings.TrimSpace(v)
			case "TTY":
				tty = strings.TrimSpace(v)
			}
		}
		if user == "" {
			continue
		}
		sess := Session{ID: len(s.Items) + 1, User: user, State: "logged_in", ClientName: Clip(host, 80), ClientIP: ipStr(host)}
		switch {
		case strings.HasPrefix(tty, "pts"):
			if host != "" {
				sess.Protocol = "ssh"
			} else {
				sess.Protocol = "local"
			}
		case strings.HasPrefix(tty, "tty"):
			sess.Protocol = "console"
		case strings.HasPrefix(tty, ":"):
			sess.Protocol = "display"
		default:
			sess.Protocol = Clip(tty, 16)
		}
		s.Items = append(s.Items, sess)
	}
}

// lastlogRecSize is sizeof(struct lastlog) on a 64-bit system: time_t, the
// line and the host name.
const lastlogRecSize = 8 + 32 + 256

// readLastlog returns the last login time per uid from /var/log/lastlog, a
// sparse file indexed by uid.
func readLastlog(uids []int) map[int]time.Time {
	out := map[int]time.Time{}
	f, err := os.Open("/var/log/lastlog")
	if err != nil {
		return out
	}
	defer f.Close()
	rec := make([]byte, lastlogRecSize)
	for _, uid := range uids {
		if uid < 0 || uid >= 100000 {
			continue
		}
		if _, err := f.ReadAt(rec, int64(uid)*lastlogRecSize); err != nil {
			continue
		}
		if ts := time.Unix(int64(uint64(rec[0])|uint64(rec[1])<<8|uint64(rec[2])<<16|uint64(rec[3])<<24|
			uint64(rec[4])<<32|uint64(rec[5])<<40|uint64(rec[6])<<48|uint64(rec[7])<<56), 0); ts.Unix() > 0 {
			out[uid] = ts
		}
	}
	return out
}

// dirChangeTime returns a directory's inode change time: the closest Linux
// has to the moment an account's home directory came into being.
func dirChangeTime(path string) *time.Time {
	st, err := os.Stat(path)
	if err != nil {
		return nil
	}
	if ts := createTime(st); !ts.IsZero() {
		return &ts
	}
	return nil
}

// CollectAccounts reads the local accounts, who may use sudo, and the state
// of their passwords.
func CollectAccounts(c *Ctx) (*Result, error) {
	ac := &Accounts{AdminGroup: "sudo / wheel", Home: "/home"}
	var fs []Finding
	add := func(cat, title, detail string, sev Severity, conf Confidence, subject string) {
		f := Finding{Module: "accounts", Category: cat, Title: title, Detail: Clip(detail, 500),
			Severity: sev, Confidence: conf, Score: sev.Rank() * 18}
		if subject != "" {
			f.Subjects = []string{"user:" + subject}
		}
		fs = append(fs, f)
	}
	uidMin := loginUIDMin(string(procRead("/etc/login.defs", 256<<10)))

	var entries []PasswdEntry
	seenNames := map[string]bool{}
	dupNames := []string{}
	for _, line := range linesOf(string(procRead("/etc/passwd", 4<<20))) {
		e, ok := ParsePasswdLine(line)
		if !ok || len(entries) >= 5000 {
			continue
		}
		if seenNames[e.Name] {
			dupNames = append(dupNames, e.Name)
		}
		seenNames[e.Name] = true
		entries = append(entries, e)
	}
	for _, name := range Uniq(dupNames, 10) {
		add(CatPrivEsc, "/etc/passwd 中存在重复的用户名", "用户 "+name+" 出现了多次：后门账号常借此顶替真实账号", SevMedium, ConfHigh, name)
	}

	// Groups: which of them grant root, and who is in them.
	groupMembers := map[string][]string{}
	gidName := map[int]string{}
	adminByGroup := map[string]bool{}
	for _, line := range linesOf(string(procRead("/etc/group", 2<<20))) {
		name, gid, members, ok := ParseGroupLine(line)
		if !ok {
			continue
		}
		groupMembers[name], gidName[gid] = members, name
		if name == "sudo" || name == "wheel" || name == "admin" {
			adminByGroup[name] = true
		}
	}

	// sudoers: direct grants, and grants through a group. Only a rule that
	// means "everything, everywhere" makes an account an administrator.
	sudoUsers, nopasswd := map[string]bool{}, map[string]bool{}
	grant := func(user string, rule SudoersRule) {
		if rule.Host != "ALL" {
			return // bound to one host
		}
		if rule.RunAs != "(ALL)" && rule.RunAs != "(ALL:ALL)" {
			return // a restricted run-as list
		}
		if rule.Commands != "ALL" && rule.Commands != "(ALL)" {
			return // limited to a few commands
		}
		sudoUsers[user] = true
		if rule.NoPasswd {
			nopasswd[user] = true
		}
	}
	sudoersFiles := []string{"/etc/sudoers"}
	if names, _ := filepath.Glob("/etc/sudoers.d/*"); len(names) > 0 {
		sudoersFiles = append(sudoersFiles, names...)
	}
	for _, f := range sudoersFiles {
		b, err := ReadFileCap(f, 1<<20)
		if err != nil {
			if f == "/etc/sudoers" && len(sudoersFiles) == 1 {
				c.Skip("sudo 规则 /etc/sudoers", ErrText(err))
			}
			continue
		}
		for _, line := range linesOf(string(b)) {
			rule, ok := ParseSudoersLine(line)
			if !ok {
				continue
			}
			if g, ok := strings.CutPrefix(rule.User, "%"); ok {
				for _, m := range groupMembers[g] {
					grant(m, rule)
				}
				continue
			}
			grant(rule.User, rule)
		}
	}
	for name := range adminByGroup {
		for _, m := range groupMembers[name] {
			sudoUsers[m] = true
		}
	}

	// Password state needs root; without it the report says so.
	shadow := map[string]ShadowState{}
	pwdChanged := map[string]time.Time{}
	if st, err := os.Stat("/etc/shadow"); err == nil {
		if b := procRead("/etc/shadow", 4<<20); b != nil {
			for _, line := range linesOf(string(b)) {
				// name:password:lastchg:... — the password field is the
				// second colon-separated field, not everything after the name.
				f := strings.SplitN(line, ":", 9)
				if len(f) < 2 || f[0] == "" {
					continue
				}
				shadow[f[0]] = ClassifyShadow(f[1])
				// The day the password last changed: field three.
				if len(f) > 2 {
					if d, err := strconv.Atoi(strings.TrimSpace(f[2])); err == nil && d > 0 {
						pwdChanged[f[0]] = time.Unix(int64(d)*86400, 0)
					}
				}
			}
		} else {
			c.Skip("口令状态 /etc/shadow", "权限不足（建议以 root 运行）")
		}
		if st.Mode().Perm()&0004 != 0 {
			add(CatCredential, "/etc/shadow 对所有用户可读", "口令哈希可被任何本地用户取走离线破解", SevHigh, ConfHigh, "")
		}
	}

	uids := make([]int, 0, len(entries))
	for _, e := range entries {
		uids = append(uids, e.UID)
	}
	lastlog := readLastlog(uids)

	for _, e := range entries {
		a := Account{Name: e.Name, FullName: Clip(e.Gecos, 80), UID: strconv.Itoa(e.UID), Home: e.Home, Shell: e.Shell}
		state, shadowKnown := shadow[e.Name]
		enabled := shadowKnown && state != ShadowLocked
		if shadowKnown {
			a.Enabled = &enabled
		}
		a.Admin = adminByGroup[gidName[e.GID]] || sudoUsers[e.Name]
		if t, ok := lastlog[e.UID]; ok {
			a.LastLogon = &t
		}
		if t, ok := pwdChanged[e.Name]; ok {
			a.PwdChanged = &t
		}
		var flags []string
		switch {
		case e.UID == 0 && e.Name != "root":
			flags = append(flags, "uid0_duplicate")
			add(CatPrivEsc, "存在 UID 为 0 的非 root 账号", "账号 "+e.Name+" 的 UID 为 0，拥有 root 的全部权限（经典后门手法）", SevHigh, ConfHigh, e.Name)
		}
		if strings.HasSuffix(e.Name, "$") {
			flags = append(flags, "dollar_suffixed")
		}
		if LinuxBackdoorName(e.Name) && (e.UID >= uidMin || LinuxLoginShell(e.Shell)) {
			flags = append(flags, "backdoor_like_name")
		}
		if nopasswd[e.Name] && a.Admin {
			flags = append(flags, "nopasswd_sudo")
		}
		if shadowKnown && state == ShadowEmpty {
			flags = append(flags, "password_not_required")
			add(CatCredential, "账号没有设置口令", "账号 "+e.Name+" 的口令字段为空", SevMedium, ConfHigh, e.Name)
		}
		if enabled && e.UID < uidMin && LinuxLoginShell(e.Shell) && !shellsWithSystemUID[e.Name] {
			flags = append(flags, "valid_shell_system")
			add(CatPrivEsc, "系统账号被赋予了登录 shell", fmt.Sprintf("账号 %s（uid %d）可登录：shell=%s，且口令未锁定", e.Name, e.UID, e.Shell), SevMedium, ConfHigh, e.Name)
		}
		if created := dirChangeTime(e.Home); created != nil && e.UID >= uidMin && c.InWindow(*created) {
			// A lived-in home directory changes its ctime all the time — every
			// file created inside touches it — so the ctime alone proves
			// nothing. A fresh account's shell set-up files were copied in with
			// it, so they share the window with the home itself.
			rcNew := 0
			for _, f := range []string{".bashrc", ".profile", ".bash_profile"} {
				if t := dirChangeTime(e.Home + "/" + f); t != nil && c.InWindow(*t) {
					rcNew++
				}
			}
			if rcNew >= 2 {
				flags = append(flags, "created_recent")
				a.Created = created
				if a.Admin {
					flags = append(flags, "new_admin_account")
					add(CatPersistence, "时间窗内出现新的管理员账号", "账号 "+e.Name+" 的主目录与 shell 配置都在时间窗内创建，且拥有 sudo/root 权限", SevHigh, ConfMedium, e.Name)
				}
			}
		}
		a.Flags = flags
		ac.Items = append(ac.Items, a)
		if a.Admin {
			ac.Admins = append(ac.Admins, e.Name)
		}
	}

	if mm := fileMode("/etc/passwd"); mm.Perm()&0002 != 0 {
		add(CatPrivEsc, "/etc/passwd 对所有用户可写", "任何本地用户都能给自己加一个 root 账号", SevHigh, ConfHigh, "")
	}
	// PAM is how sshd, su and login check a password: replacing a module
	// (pam_unix.so) with something else is a classic authentication backdoor,
	// and its mtime/ownership will differ from the package's.
	if libs, err := filepath.Glob("/lib/*-linux-gnu/security/pam_unix.so"); err == nil {
		for _, p := range libs {
			if st, err := os.Stat(p); err == nil && c.InWindow(st.ModTime()) {
				add(CatCredential, "PAM 模块 pam_unix.so 在时间窗内被修改", p+" 的修改时间在分析时间窗内：认证模块被替换后任何口令都能通过（PAM 后门）", SevHigh, ConfHigh, "")
			}
		}
	}
	if names, _ := filepath.Glob("/etc/pam.d/*"); len(names) > 0 {
		for _, name := range names {
			text, err := ReadFileCap(name, 64<<10)
			if err != nil {
				continue
			}
			bad := false
			for _, line := range strings.Split(string(text), "\n") {
				t := strings.TrimSpace(line)
				if t == "" || strings.HasPrefix(t, "#") {
					continue
				}
				if strings.Contains(t, "pam_permit.so") && strings.Contains(t, "auth") {
					bad = true
					break
				}
			}
			if bad {
				if st, err := os.Stat(name); err == nil && c.InWindow(st.ModTime()) {
					add(CatCredential, "PAM 配置在时间窗内被改为无条件放行", name+" 的 auth 链引用了 pam_permit.so 且近期被修改：认证可能被改成永远成功", SevMedium, ConfHigh, "")
				}
			}
		}
	}
	// chattr +i on an account file stops the administrator from fixing it,
	// and is a classic companion of an account backdoor.
	for _, f := range []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers"} {
		if imm, app := immutableFile(f); imm || app {
			how := "chattr +i（不可修改）"
			if app {
				how = "chattr +a（只可追加）"
			}
			add(CatDefenseEvasion, "账号相关文件被设为不可变", f+" 带有 "+how+" 属性：管理员无法修改或删除它，常见于后门账号的固化", SevMedium, ConfHigh, "")
		}
	}
	for _, f := range sudoersFiles {
		if st, err := os.Stat(f); err == nil && (st.Mode().Perm()&0022 != 0 || fileOwner(f) != 0 && fileOwner(f) != -1) {
			add(CatPrivEsc, "sudoers 文件可被非 root 改写", f+" 的属主或权限不符合要求，普通用户可给自己加免密 sudo", SevHigh, ConfHigh, "")
		}
	}
	return ModuleResult("accounts", "accounts.json", ac, fs), nil
}

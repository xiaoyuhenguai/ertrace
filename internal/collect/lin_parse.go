package collect

import (
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Linux keeps its configuration in text files under /etc and /proc. The
// parsers in this file turn those into structures. They are pure, so they are
// unit-tested on any platform; the lin_*.go collectors only do the reading.

// ---------------------------------------------------------------------------
// Accounts

// PasswdEntry is one line of /etc/passwd.
type PasswdEntry struct {
	Name  string
	UID   int
	GID   int
	Gecos string
	Home  string
	Shell string
}

// ParsePasswdLine reads "name:x:uid:gid:gecos:home:shell".
func ParsePasswdLine(line string) (PasswdEntry, bool) {
	f := strings.Split(strings.TrimRight(line, "\r\n"), ":")
	if len(f) < 7 || f[0] == "" {
		return PasswdEntry{}, false
	}
	uid, e1 := strconv.Atoi(f[2])
	gid, e2 := strconv.Atoi(f[3])
	if e1 != nil || e2 != nil {
		return PasswdEntry{}, false
	}
	return PasswdEntry{Name: f[0], UID: uid, GID: gid, Gecos: f[4], Home: f[5], Shell: f[6]}, true
}

// ParseGroupLine reads "name:x:gid:member1,member2" and returns the members.
func ParseGroupLine(line string) (name string, gid int, members []string, ok bool) {
	f := strings.Split(strings.TrimRight(line, "\r\n"), ":")
	if len(f) < 4 || f[0] == "" {
		return "", 0, nil, false
	}
	g, err := strconv.Atoi(f[2])
	if err != nil {
		return "", 0, nil, false
	}
	if f[3] != "" {
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				members = append(members, m)
			}
		}
	}
	return f[0], g, members, true
}

// ShadowState classifies the encrypted-password field of /etc/shadow.
type ShadowState int

const (
	ShadowLocked ShadowState = iota // "!" or "*": no password can log in
	ShadowEmpty                     // "": any password works
	ShadowUsable                    // a hash: the right password works
)

// ClassifyShadow reads one field of a shadow line.
func ClassifyShadow(field string) ShadowState {
	switch {
	case field == "":
		return ShadowEmpty
	case field[0] == '!' || field[0] == '*':
		return ShadowLocked
	}
	return ShadowUsable
}

// nonLoginShells are the shells that cannot run a command.
var nonLoginShells = map[string]bool{
	"": true, "/sbin/nologin": true, "/usr/sbin/nologin": true, "/usr/bin/nologin": true, "/bin/nologin": true,
	"/bin/false": true, "/usr/bin/false": true, "/sbin/false": true, "/bin/sync": true, "/bin/halt": true,
	"/sbin/halt": true, "/bin/shutdown": true, "/sbin/shutdown": true, "/usr/bin/git-shell": true,
	"/usr/sbin/git-shell": true, "/bin/git-shell": true, "/dev/null": true, "/run/nologin": true,
}

// LinuxLoginShell reports whether shell gives an interactive or scripted login.
func LinuxLoginShell(shell string) bool {
	return !nonLoginShells[strings.TrimSpace(shell)]
}

// shellsWithSystemUID are system accounts that distributions ship with a real
// shell; they are only alarming when a password works for them.
var shellsWithSystemUID = map[string]bool{
	"root": true, "sync": true, "shutdown": true, "halt": true, "operator": true, "git": true, "postgres": true,
	"mysql": true, "oracle": true, "tomcat": true, "vagrant": true, "ansible": true, "ftp": true, "deck": true,
	"tss": true, "usbmux": true, "clamav": true, "news": true, "mail": true, "postfix": true,
}

var reLinuxBackdoorName = regexp.MustCompile(`^(?:toor|root[0-9_-]+$|admin(?:istrator)?[0-9_-]*$|test[0-9]*$|guest[0-9]*$|` +
	`user[0-9]*$|sys(?:tem)?[0-9]*$|(?:apache|nginx|sshd|backup|service|support|deploy|temp|default|manager)[0-9]*$|[-.+][\w.-]*|\S+\s+\S+)$`)

// LinuxBackdoorName reports account names that follow the patterns of backdoor
// accounts: familiar names with a suffix, a leading dot or dash, embedded
// spaces, or letters outside ASCII (homoglyphs). Alone this is a weak signal.
func LinuxBackdoorName(name string) bool {
	if name == "root" || name == "" {
		return false
	}
	if !isASCII(name) {
		return true
	}
	return reLinuxBackdoorName.MatchString(name)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// SudoersRule is one user specification from a sudoers file.
type SudoersRule struct {
	User      string // may be "%group"
	Host      string
	RunAs     string
	NoPasswd  bool
	Commands  string
	FullShell bool // ALL=(ALL) ALL in some spelling: a password away from root
}

var reSudoTag = regexp.MustCompile(`^(?:(?:NOPASSWD|PASSWD|NOEXEC|EXEC|SETENV|MAIL|NOMAIL|FOLLOW|NOFOLLOW|LOG_INPUT|NOLOG_INPUT|LOG_OUTPUT|NOLOG_OUTPUT|INTERCEPT|NOINTERCEPT):)+`)

// ParseSudoersLine parses a user specification such as
// "alice ALL=(ALL:ALL) NOPASSWD: ALL" or "%wheel ALL=(ALL) ALL". Alias
// definitions, Defaults and include directives are not rules and return false.
func ParseSudoersLine(line string) (SudoersRule, bool) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' { // "#includedir" and "#include" as well
		return SudoersRule{}, false
	}
	if c := line[0]; c >= 'A' && c <= 'Z' { // Cmnd_Alias, Host_Alias, Defaults, ...
		return SudoersRule{}, false
	}
	f := strings.Fields(line)
	if len(f) < 3 {
		return SudoersRule{}, false
	}
	// The "=" separates hosts from the run-as list and may be glued to either
	// neighbour or stand alone; inside the list, spaces are optional:
	// "ALL=(ALL:ALL)", "ALL = (ALL)" and "ALL = (ALL : ALL)" all read alike.
	hi := 1
	for hi < len(f) && !strings.Contains(f[hi], "=") {
		hi++
	}
	if hi >= len(f) {
		return SudoersRule{}, false
	}
	hosts := append([]string{}, f[1:hi]...)
	if lhs, rhs, _ := strings.Cut(f[hi], "="); lhs != "" {
		hosts = append(hosts, lhs) // "host=(runas)"
		f[hi] = rhs
	} else {
		f[hi] = rhs // "= (runas)" or "host = (runas)"
	}
	spec := strings.TrimSpace(strings.Join(f[hi:], " "))
	depth, end := 0, -1
	for i := 0; i < len(spec); i++ {
		switch spec[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				end = i
			}
		}
		if end >= 0 {
			break
		}
	}
	rest := ""
	if end >= 0 {
		rest = strings.TrimSpace(spec[end+1:])
	}
	if end < 0 || rest == "" || !strings.HasPrefix(spec, "(") {
		return SudoersRule{}, false
	}
	runas := strings.ReplaceAll(spec[:end+1], " ", "")
	nopasswd := false
	// Tags precede the commands and are separated by colons, with or without
	// spaces: "NOPASSWD: ALL", "NOPASSWD:NOEXEC: ALL", "NOPASSWD:ALL".
	cmds := strings.Fields(rest)
	i := 0
	for i < len(cmds) {
		prefix := reSudoTag.FindString(cmds[i])
		if prefix == "" {
			break
		}
		for _, t := range strings.Split(strings.TrimSuffix(prefix, ":"), ":") {
			switch strings.ToUpper(t) {
			case "NOPASSWD":
				nopasswd = true
			case "PASSWD":
				nopasswd = false
			}
		}
		if cmds[i] = strings.TrimPrefix(cmds[i], prefix); cmds[i] == "" {
			i++
		}
	}
	if i >= len(cmds) {
		return SudoersRule{}, false
	}
	r := SudoersRule{User: f[0], Host: strings.Join(hosts, ","), RunAs: runas, NoPasswd: nopasswd, Commands: strings.Join(cmds[i:], " ")}
	r.FullShell = len(hosts) == 1 && r.Host == "ALL" && (r.RunAs == "(ALL)" || r.RunAs == "(ALL:ALL)") &&
		(r.Commands == "ALL" || r.Commands == "(ALL)")
	return r, true
}

// ---------------------------------------------------------------------------
// Cron

// CronEntry is one scheduled job of a crontab.
type CronEntry struct {
	Schedule string
	User     string
	Command  string
}

var (
	reCronSpecial = regexp.MustCompile(`^(@(?:reboot|yearly|annually|monthly|weekly|daily|hourly|midnight))\s+(.*)$`)
	reCronField   = regexp.MustCompile(`^[\dA-Za-z*/,\-?]+$`)
)

// ParseCronLine parses a job line of a crontab. System crontabs (/etc/crontab,
// /etc/cron.d) name the account after the schedule, a user's own crontab does
// not, which withUser says. Comments, blank lines and variable assignments
// are not jobs.
func ParseCronLine(line string, withUser bool) (CronEntry, bool) {
	line = strings.TrimSpace(strings.TrimRight(line, "\r"))
	if line == "" || line[0] == '#' {
		return CronEntry{}, false
	}
	if m := reCronSpecial.FindStringSubmatch(line); m != nil {
		rest := m[2]
		if withUser {
			user, cmd, ok := strings.Cut(rest, " ")
			if !ok {
				user, cmd, ok = strings.Cut(rest, "\t")
			}
			if !ok {
				return CronEntry{}, false
			}
			return CronEntry{Schedule: m[1], User: user, Command: strings.TrimSpace(cmd)}, true
		}
		return CronEntry{Schedule: m[1], Command: strings.TrimSpace(rest)}, true
	}
	f := strings.Fields(line)
	need := 6
	if withUser {
		need = 7
	}
	if len(f) < need {
		return CronEntry{}, false
	}
	for _, s := range f[:5] {
		if !reCronField.MatchString(s) {
			return CronEntry{}, false // an assignment ("MAILTO=root") or garbage
		}
	}
	sched := strings.Join(f[:5], " ")
	if withUser {
		return CronEntry{Schedule: sched, User: f[5], Command: strings.Join(f[6:], " ")}, true
	}
	return CronEntry{Schedule: sched, Command: strings.Join(f[5:], " ")}, true
}

// ---------------------------------------------------------------------------
// systemd

// UnitInfo is what matters for triage in a systemd unit file.
type UnitInfo struct {
	Description  string
	Type         string // simple, forking, oneshot, ...
	User         string
	WorkingDir   string
	ExecStart    []string
	ExecStartPre []string
	ExecStop     []string
	Environment  []string
	Listen       []string
	OnCalendar   string
	AfterBoot    string
	WantedBy     string
	HasInstall   bool
}

var reSysdAssignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// ParseSystemdUnit reads the [Unit], [Service], [Timer], [Socket] and [Install]
// sections. Backslash continuations are joined; "#" and ";" start comments.
func ParseSystemdUnit(text string) UnitInfo {
	var u UnitInfo
	section := ""
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(strings.TrimRight(lines[i], "\r"))
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) && len(line) < 4000 {
			i++
			line = strings.TrimSpace(strings.TrimSuffix(line, "\\")) + " " + strings.TrimSpace(strings.TrimRight(lines[i], "\r"))
		}
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch section {
		case "[Unit]":
			if k == "Description" {
				u.Description = strings.Trim(v, `"`)
			}
		case "[Service]":
			switch k {
			case "Type":
				u.Type = v
			case "User":
				u.User = v
			case "WorkingDirectory":
				u.WorkingDir = v
			case "ExecStart":
				u.ExecStart = append(u.ExecStart, trimExecPrefix(v))
			case "ExecStartPre", "ExecStartPost":
				u.ExecStartPre = append(u.ExecStartPre, trimExecPrefix(v))
			case "ExecStop", "ExecStopPost", "ExecReload":
				u.ExecStop = append(u.ExecStop, trimExecPrefix(v))
			case "Environment", "EnvironmentFile":
				u.Environment = append(u.Environment, k+"="+strings.Trim(v, `"`))
			}
		case "[Timer]":
			switch k {
			case "OnCalendar":
				u.OnCalendar = v
			case "OnBootSec", "OnStartupSec", "OnUnitActiveSec", "OnActiveSec":
				u.AfterBoot = k + "=" + v
			}
		case "[Socket]":
			if strings.HasPrefix(k, "Listen") {
				u.Listen = append(u.Listen, k+"="+v)
			}
		case "[Install]":
			u.HasInstall = true
			if k == "WantedBy" {
				u.WantedBy = v
			}
		}
	}
	return u
}

// trimExecPrefix drops the markers that change how a failure is handled
// ("-", ":", "+", "!", "@") rather than which program runs.
func trimExecPrefix(v string) string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "-") || strings.HasPrefix(v, "@") || strings.HasPrefix(v, ":") || strings.HasPrefix(v, "+") ||
		strings.HasPrefix(v, "!") {
		v = strings.TrimSpace(strings.TrimLeft(v, "-@:+!"))
	}
	return v
}

// ExecProgram extracts the program of a systemd ExecStart value, skipping
// environment assignments in front of it and dropping quotes:
// "/bin/sh -c 'x'" → "/bin/sh", "FOO=1 /usr/bin/x" → "/usr/bin/x".
func ExecProgram(exec string) (prog, args string) {
	s := strings.TrimSpace(exec)
	for {
		var head, rest string
		switch {
		case s == "":
			return "", ""
		case s[0] == '"': // a quoted path may contain spaces
			head, rest = s, ""
			if i := strings.IndexByte(s[1:], '"'); i >= 0 {
				head, rest = s[:i+2], strings.TrimSpace(s[i+2:])
			}
		default:
			head, rest = s, ""
			if i := strings.IndexAny(s, " \t"); i >= 0 {
				head, rest = s[:i], strings.TrimSpace(s[i+1:])
			}
		}
		if head != "" && head[0] != '"' && reSysdAssignment.MatchString(head) {
			s = rest
			continue
		}
		return strings.Trim(head, `"'`), rest
	}
}

// ---------------------------------------------------------------------------
// sshd and authorized keys

// SSHConf holds the sshd settings that decide how a host can be entered.
type SSHConf struct {
	PermitRootLogin        string
	PasswordAuthentication string
	PermitEmptyPasswords   string
	PubkeyAuthentication   string
	AuthorizedKeysFile     []string
	Port                   []string
	ListenAddress          []string
	AllowTcpForwarding     string
	PermitUserEnvironment  string
	GatewayPorts           string
	AuthorizedKeysCommand  string
}

var reSSHKeyType = regexp.MustCompile(`^(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ecdsa-sha2-nistp256|ssh-ed25519)@openssh\.com)(?:-cert-v01@openssh\.com)?$`)

// ParseSSHConfig reads sshd_config-style "Key value" lines. As in OpenSSH, the
// first value given for a keyword is the one that counts.
func ParseSSHConfig(text string) SSHConf {
	var c SSHConf
	set := func(dst *string, v string) {
		if v != "" && *dst == "" {
			*dst = v
		}
	}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || line[0] == '#' {
			continue
		}
		i := strings.IndexAny(line, " \t") // the keyword is followed by a space or a tab
		if i < 0 {
			continue
		}
		k, v := strings.ToLower(line[:i]), strings.Trim(strings.TrimSpace(line[i+1:]), `"`)
		switch k {
		case "permitrootlogin":
			set(&c.PermitRootLogin, v)
		case "passwordauthentication":
			set(&c.PasswordAuthentication, v)
		case "permitemptypasswords":
			set(&c.PermitEmptyPasswords, v)
		case "pubkeyauthentication":
			set(&c.PubkeyAuthentication, v)
		case "authorizedkeysfile":
			c.AuthorizedKeysFile = strings.Fields(v)
		case "port":
			c.Port = append(c.Port, v)
		case "listenaddress":
			c.ListenAddress = append(c.ListenAddress, v)
		case "allowtcpforwarding":
			c.AllowTcpForwarding = v
		case "permituserenvironment":
			c.PermitUserEnvironment = v
		case "gatewayports":
			c.GatewayPorts = v
		case "authorizedkeyscommand":
			c.AuthorizedKeysCommand = v
		}
	}
	return c
}

// ParseAuthorizedKey splits "options key-type base64-data comment". data is
// kept as a short prefix, enough to tell keys apart without keeping the key.
func ParseAuthorizedKey(line string) (options, typ, data, comment string, ok bool) {
	f := strings.Fields(strings.TrimSpace(line))
	if len(f) == 0 || f[0][0] == '#' {
		return "", "", "", "", false
	}
	// Options may be quoted and contain spaces ('command="/usr/bin/x a"'),
	// so the key type is looked for rather than assumed to be the second word.
	i := 0
	for i < len(f) && !reSSHKeyType.MatchString(f[i]) {
		i++
	}
	if i+1 >= len(f) { // a type without key material is not a key
		return "", "", "", "", false
	}
	options = strings.Join(f[:i], " ")
	typ = f[i]
	data = Clip(f[i+1], 24)
	return options, typ, data, strings.Join(f[min(i+2, len(f)):], " "), true
}

// ParseXDGDesktop reads Name, Exec and Hidden from a .desktop launcher.
func ParseXDGDesktop(text string) (name, exec string, hidden bool) {
	for _, raw := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(raw), "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "Name":
			if name == "" {
				name = strings.TrimSpace(v)
			}
		case "Exec":
			if exec == "" {
				exec = strings.TrimSpace(v)
			}
		case "Hidden":
			hidden = strings.EqualFold(strings.TrimSpace(v), "true")
		}
	}
	return name, exec, hidden
}

// ---------------------------------------------------------------------------
// Web shells

var webshellSigs = []indicator{
	{regexp.MustCompile(`(?i)\b(?:eval|assert)\s*\(\s*(?:@\s*)?(?:\$_(?:POST|GET|REQUEST|COOKIE)\b|base64_decode\s*\(|str_rot13\s*\(|gzinflate\s*\()`), "eval_request", 65},
	{regexp.MustCompile(`(?i)\b(?:system|shell_exec|passthru|popen|proc_open)\s*\(\s*(?:@\s*)?(?:\$_(?:POST|GET|REQUEST|COOKIE)\b|base64_decode\s*\(|\$\w+\s*\()`), "exec_request", 60},
	{regexp.MustCompile(`(?i)\bexec\s*\(\s*(?:@\s*)?(?:\$_(?:POST|GET|REQUEST|COOKIE)\b|\$\w+\s*\(\s*\$_)`), "exec_request", 60},
	{regexp.MustCompile(`(?i)\b(?:call_user_func(?:_array)?|array_map|usort|uasort|preg_replace_callback|register_shutdown_function|array_filter|array_reduce|ob_start)\s*\(\s*(?:@\s*)?\$_(?:POST|GET|REQUEST|COOKIE)\b`), "callback_request", 60},
	{regexp.MustCompile(`(?i)\b(?:assert|array_map|array_filter|usort|uasort|call_user_func(?:_array)?|array_walk|register_shutdown_function|ob_start|preg_replace_callback)\s*\(\s*['"][A-Za-z_]+['"]\s*,\s*(?:@\s*)?\$_(?:POST|GET|REQUEST|COOKIE)\b`), "callback_request", 60},
	{regexp.MustCompile(`(?i)\b(?:include|require)(?:_once)?\s*\(\s*(?:@\s*)?\$_(?:GET|POST|REQUEST|COOKIE)\b`), "include_request", 60},
	{regexp.MustCompile(`(?i)\bpreg_replace\s*\(\s*['"][^'"]*?/[^'"]*e['"]`), "preg_replace_eval", 55},
	{regexp.MustCompile(`Runtime\.getRuntime\(\)\s*\.\s*exec|ProcessBuilder\s*\(|ScriptEngineManager|new\s+GroovyShell|InitialContext\.lookup\s*\(\s*request`), "jsp_exec", 45},
	{regexp.MustCompile(`System\.Diagnostics\.Process\.Start\s*\(`), "asp_process_start", 40},
	{regexp.MustCompile(`(?i)\b(?:Assembly\.Load|AppDomain\.CurrentDomain\.Load)\s*\(.{0,120}(?:BinaryRead|InputStream|Request)`), "asp_in_memory", 60},
	{regexp.MustCompile(`(?i)\b(?:FilesMan|c99sh|r57sh|b374k|WSO\s*version|p0wny-shell|alfa\s*shell|bypass\s*shell)\b`), "known_family", 65},
	{regexp.MustCompile(`(?i)\b(?:eval|assert)\s*\(\s*\$\w+\s*\)`), "eval_variable", 35},
	{regexp.MustCompile(`(?i)\bcreate_function\s*\(`), "create_function", 20},
	{regexp.MustCompile(`(?i)\$\w+\s*=\s*\$\w+\s*\(\s*\$\w+\s*\)`), "variable_function", 25},
	{regexp.MustCompile(`(?i)\$\w+\s*=\s*\$\w+\s*\(\s*(?:@\s*)?\$_(?:POST|GET|REQUEST|COOKIE)\b`), "variable_call_request", 55},
	{regexp.MustCompile(`(?i)\$\w+\s*\[\s*\d+\s*\]\s*\(\s*\$\w+\s*\[\s*\d+\s*\]\s*\)`), "array_function", 30},
	{regexp.MustCompile(`(?i)\$\w+\s*=\s*(?:base64_decode|str_rot13|gzinflate|gzuncompress|rawurldecode)\s*\(\s*\$\w+\s*\)`), "decoder_chain", 15},
	{regexp.MustCompile(`(?i)php://input`), "input_stream", 15},
	{regexp.MustCompile(`(?i)\bmove_uploaded_file\s*\(\s*\$_FILES`), "upload_handler", 10},
}

// WebshellScore scores the content of a script for shell behaviour: request
// data flowing into eval, command execution or callbacks, loaders, and the
// names of known families. Only the first 512 KB are read.
func WebshellScore(content []byte) (reasons []string, score int) {
	if len(content) > 512<<10 {
		content = content[:512<<10]
	}
	reasons, score = scoreText(string(content), webshellSigs)
	return Uniq(reasons, 0), score
}

// WebshellCandidate is the score at which a script is reported as a shell.
const WebshellCandidate = 45

// ---------------------------------------------------------------------------
// /proc

// ProcStat holds the fields of /proc/<pid>/stat ertrace uses.
type ProcStat struct {
	Comm      string
	State     byte
	PPID      int
	Session   int
	StartTick uint64 // since boot, in clock ticks
}

// ParseProcStat parses a stat line. comm sits in parentheses and may itself
// contain spaces or parentheses, so everything up to the last ")" is the name.
func ParseProcStat(line string) (ProcStat, bool) {
	i := strings.IndexByte(line, '(')
	j := strings.LastIndexByte(line, ')')
	if i < 0 || j < i || len(line) < 2 {
		return ProcStat{}, false
	}
	f := strings.Fields(line[j+1:]) // f[0]=state f[1]=ppid f[2]=pgrp f[3]=session ... f[19]=starttime
	if len(f) < 20 || f[0] == "" {
		return ProcStat{}, false
	}
	ppid, e1 := strconv.Atoi(f[1])
	sess, e2 := strconv.Atoi(f[3])
	st, e3 := strconv.ParseUint(f[19], 10, 64)
	if e1 != nil || e2 != nil || e3 != nil {
		return ProcStat{}, false
	}
	return ProcStat{Comm: line[i+1 : j], State: f[0][0], PPID: ppid, Session: sess, StartTick: st}, true
}

// ParseProcStatus reads the real uid, thread count and name from
// /proc/<pid>/status, plus the thread-group id (the leader's pid; 0 when the
// file does not say). uid is -1 when the file does not say.
func ParseProcStatus(text string) (uid int, threads int, name string, tgid int) {
	uid = -1
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Name":
			name = v
		case "Tgid":
			if n, err := strconv.Atoi(v); err == nil {
				tgid = n
			}
		case "Uid":
			if f := strings.Fields(v); len(f) >= 4 {
				if n, err := strconv.Atoi(f[0]); err == nil {
					uid = n
				}
			}
		case "Threads":
			threads, _ = strconv.Atoi(v)
		}
	}
	return uid, threads, name, tgid
}

// CgroupInfo is derived from /proc/<pid>/cgroup.
type CgroupInfo struct {
	Unit      string // systemd unit or scope the process was started in
	Container string // container id when it runs inside one
}

// ParseCgroup reads /proc/<pid>/cgroup, v1 or v2 layout. The systemd line is
// preferred, since it names the unit; container runtimes leave their own paths.
func ParseCgroup(text string) CgroupInfo {
	var out CgroupInfo
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		parts := strings.Split(line, ":")
		p, ctrl := parts[len(parts)-1], ""
		if len(parts) == 3 {
			ctrl = parts[1]
		}
		p = strings.TrimSuffix(p, "/")
		last := p[strings.LastIndexByte(p, '/')+1:]
		container := strings.HasPrefix(p, "/docker/") || strings.HasPrefix(p, "/kubepods") || strings.HasPrefix(p, "/lxc/") ||
			strings.HasPrefix(last, "docker-") || strings.HasPrefix(last, "libpod-") || strings.Contains(p, "containerd-") ||
			strings.HasPrefix(p, "/system.slice/docker-") || strings.HasPrefix(p, "/system.slice/libpod-")
		if container && out.Container == "" {
			id := strings.TrimSuffix(strings.TrimSuffix(last, ".scope"), ".service")
			out.Container = clipASCII(strings.TrimPrefix(strings.TrimPrefix(id, "docker-"), "libpod-"), 12)
		}
		if (ctrl == "name=systemd" || ctrl == "") && last != "" && out.Unit == "" {
			out.Unit = last
		}
	}
	return out
}

// reKthreadName matches the names Linux gives its kernel threads.
var reKthreadName = regexp.MustCompile(`^(?:kworker|ksoftirqd|kswapd|kcompactd|kthreadd|migration/|rcu_|cpuhp|idle_inject|watchdog/|kblockd|kjournald|jbd2|oom_reaper|kintegrityd|kdevtmpfs|khungtaskd|irq/|scsi_|md/|bioset|kobj_uevent|kthrotld|zswap|netns)`)

// LooksKthread reports whether comm looks like a kernel worker's name.
func LooksKthread(comm string) bool {
	return comm != "" && reKthreadName.MatchString(comm)
}

// reKthreadArgv matches a command line dressed up as a kernel thread.
var reKthreadArgv = regexp.MustCompile(`^\[[\w/,:.\- +]*\]$`)

// clipASCII cuts an identifier (hex ids, numbers) to n bytes.
func clipASCII(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---------------------------------------------------------------------------
// Paths

var linuxTempDirs = []string{"/tmp", "/var/tmp", "/dev/shm", "/run/shm", "/run/user", "/ramdisk", "/memdisk", "/mnt/ram"}

// TempLinuxPath reports the world-writable scratch trees and the per-user
// runtime directories: nothing that belongs there should be executing.
func TempLinuxPath(p string) bool {
	if p == "" {
		return false
	}
	for _, d := range linuxTempDirs {
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

// dotfileZones are the trees where hidden names are everyday business.
var dotfileZones = []string{"/home/", "/root", "/usr/share/", "/usr/local/share/", "/var/www/", "/srv/",
	"/usr/lib/debug/", "/usr/src/", "/usr/local/src/"}

// HiddenLinuxPath reports a path with a dot-prefixed directory or file name
// outside the places where dotfiles are normal. Malware hides in plain sight
// this way, and nothing legitimate lives in /usr/bin/.x/.
func HiddenLinuxPath(p string) bool {
	if p == "" || !strings.HasPrefix(p, "/") {
		// A bare command name (systemd's "systemctl", a PATH lookup) is not a
		// path at all: path.Dir would say "." and every unit with an
		// unqualified ExecStart would read as hidden.
		return false
	}
	dir := path.Dir(p)
	for _, z := range dotfileZones {
		if dir == strings.TrimSuffix(z, "/") || strings.HasPrefix(dir, z) {
			return false
		}
	}
	if strings.HasPrefix(path.Base(p), ".") {
		return true
	}
	for _, comp := range strings.Split(dir, "/") {
		if strings.HasPrefix(comp, ".") {
			return true
		}
	}
	return false
}

var linuxCommandDirs = []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/", "/usr/local/sbin/",
	"/usr/lib/", "/usr/libexec/", "/usr/lib64/", "/lib/", "/lib64/", "/snap/", "/nix/store/"}

// CommandLinuxDir reports the directories that hold the system's own programs.
// The per-user shell PATH starts with them; a system program running from
// anywhere else is an impostor.
func CommandLinuxDir(p string) bool {
	for _, d := range linuxCommandDirs {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

var linuxSystemDirs = []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/", "/usr/local/sbin/",
	"/usr/lib/", "/usr/libexec/", "/usr/lib64/", "/lib/", "/lib64/", "/boot/", "/etc/systemd/", "/etc/init.d/",
	"/usr/local/lib/", "/etc/cron.d/", "/etc/profile.d/"}

// SystemLinuxDir reports the trees where only the administrator and the
// package manager should ever write a program.
func SystemLinuxDir(p string) bool {
	for _, d := range linuxSystemDirs {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

// linuxSystemNames are process names malware borrows to read as harmless.
var linuxSystemNames = map[string]bool{
	"sshd": true, "sshd-session": true, "sshd-auth": true, "ssh": true, "ssh-agent": true, "scp": true, "sftp-server": true,
	"bash": true, "sh": true, "dash": true, "zsh": true, "ksh": true, "login": true, "su": true, "sudo": true, "sudoedit": true,
	"cron": true, "crond": true, "atd": true, "anacron": true, "systemd": true, "systemd-journald": true, "systemd-logind": true,
	"systemd-udevd": true, "systemd-resolved": true, "systemd-networkd": true, "systemd-timesyncd": true, "udev": true, "udevd": true,
	"init": true, "dbus-daemon": true, "dbus-broker": true, "rsyslogd": true, "syslogd": true, "rsync": true, "rpcbind": true,
	// Kernels before 6.6 cut comm at 15 characters, so the long systemd names
	// appear truncated; an impostor uses the truncated spelling.
	"systemd-resolve": true, "systemd-network": true, "systemd-timesy": true, "systemd-journal": true,
	"nginx": true, "httpd": true, "apache2": true, "lighttpd": true, "caddy": true, "mysqld": true, "mariadbd": true, "postgres": true,
	"redis-server": true, "memcached": true, "php-fpm": true, "docker": true, "dockerd": true, "containerd": true, "kubelet": true,
	"snmpd": true, "ntpd": true, "chronyd": true, "vsftpd": true, "pure-ftpd": true, "postfix": true, "smtpd": true, "sendmail": true,
	"dovecot": true, "named": true, "dhcpd": true, "dhclient": true, "openvpn": true, "wg-quick": true, "charon": true, "sssd": true,
	"logrotate": true, "agetty": true, "gdm3": true, "lightdm": true, "sddm": true, "polkitd": true, "cupsd": true, "avahi-daemon": true,
	"bluetoothd": true, "nfsd": true, "nmbd": true, "smbd": true, "winbindd": true, "uwsgi": true, "gunicorn": true, "keepalived": true,
	"haproxy": true, "varnishd": true, "squid": true, "xinetd": true, "telnetd": true, "auditd": true, "firewalld": true, "zabbix_agentd": true,
	"telegraf": true, "collectd": true, "monit": true, "supervisord": true, "consul": true, "etcd": true, "corosync": true, "tuned": true,
	"snapd": true, "cloud-init": true, "qemu-ga": true, "vmtoolsd": true, "wpa_supplicant": true, "crontab": true,
}

// suidExpected are the setuid programs a stock distribution ships, by name.
var suidExpected = map[string]bool{
	"su": true, "sudo": true, "sudoedit": true, "doas": true, "passwd": true, "chsh": true, "chfn": true, "chage": true,
	"expiry": true, "gpasswd": true, "newgrp": true, "sg": true, "chpasswd": true, "unix_chkpwd": true, "pam_extrausers_chkpwd": true,
	"mount": true, "umount": true, "mount.nfs": true, "umount.nfs": true, "mount.nfs4": true, "umount.nfs4": true, "mount.cifs": true,
	"umount.cifs": true, "cifs.upcall": true, "cifscreds": true, "pkexec": true, "polkit-agent-helper-1": true, "fusermount": true,
	"fusermount3": true, "fusermount-glusterfs": true, "ping": true, "ping6": true, "pppd": true, "dhclient": true, "ssh-keysign": true,
	"at": true, "crontab": true, "bwrap": true, "snap-confine": true, "newuidmap": true, "newgidmap": true, "vlock": true, "wall": true,
	"write": true, "ntfs-3g": true, "ntfs-3g.probe": true, "suexec": true, "usernetctl": true, "userhelper": true, "lxc-user-nic": true,
	"pt_chown": true, "dbus-daemon-launch-helper": true, "Xorg.wrap": true, "spice-client-glib-usb-acl-helper": true,
	"kscreenlocker_helper": true, "kcheckpass": true, "kdesud": true, "start_kdeinit": true, "kpac_dhcp_helper": true, "kppp": true,
	"pam_timestamp_check": true, "mtr": true, "mtr-packet": true, "dumpcap": true, "vpnc": true, "openconnect": true, "fping": true,
	"arping": true, "check_icmp": true, "check_dhcp": true, "nrpe": true, "rssh": true, "exim": true, "exim4": true, "postdrop": true,
	"postqueue": true, "mandb": true, "locate": true, "kismet_capture": true, "qemu-bridge-helper": true,
	"vmware-user-suid-wrapper": true, "vmware-vmblock-fuse": true, "vmhgfs-fuse": true, "VGAuthService": true,
	"dmcrypt-get-device": true, "utempter": true, "gnome-pty-helper": true, "gst-ptp-helper": true, "chrome-sandbox": true,
	"opera_sandbox": true, "electron-chrome-sandbox": true, "anydesk": true, "rustdesk": true, "ToDesk": true,
	"sunloginclient": true, "EasyConnect": true, "svpnservice": true, "EasyMonitor": true, "aliyun-service": true,
	"TeamViewer": true, "pkcon": true,
}

// suidExpectedPaths identifies programs that are known by where they live.
var suidExpectedPaths = map[string]bool{
	"/usr/lib/openssh/ssh-keysign": true, "/usr/lib/ssh/ssh-keysign": true, "/usr/libexec/openssh/ssh-keysign": true,
	"/usr/lib/dbus-1.0/dbus-daemon-launch-helper": true, "/usr/libexec/dbus-1/dbus-daemon-launch-helper": true,
	"/usr/lib/xorg/Xorg.wrap": true, "/usr/libexec/Xorg.wrap": true, "/usr/lib/x86_64-linux-gnu/Xorg.wrap": true,
	"/usr/lib/polkit-1/polkit-agent-helper-1": true, "/usr/libexec/polkit-1/polkit-agent-helper-1": true,
	"/usr/lib/eject/dmcrypt-get-device": true, "/usr/libexec/dmcrypt-get-device": true,
	"/usr/lib/spice-gtk/spice-client-glib-usb-acl-helper": true, "/usr/libexec/spice-gtk/spice-client-glib-usb-acl-helper": true,
	"/usr/lib/cups/backend/snmp": true, "/usr/lib/cups/daemon/cups-exec": true,
	"/usr/lib/snapd/snap-confine": true, "/usr/libexec/snapd/snap-confine": true,
	"/usr/libexec/pt_chown": true, "/usr/lib/pt_chown": true,
	"/usr/libexec/utempter/utempter": true, "/usr/libexec/qemu-bridge-helper": true, "/usr/lib/qemu/qemu-bridge-helper": true,
	"/opt/google/chrome/chrome-sandbox": true,
	"/usr/lib/virtualbox/VBoxHeadless":  true, "/usr/lib/virtualbox/VBoxNetAdpCtl": true, "/usr/lib/virtualbox/VBoxNetDHCP": true,
	"/usr/lib/virtualbox/VBoxSVC": true, "/usr/lib/virtualbox/VBoxExtPackHelperApp": true,
}

// SUIDWhitelisted reports a setuid/setgid program a stock distribution ships.
func SUIDWhitelisted(p string) bool {
	base := path.Base(p)
	return suidExpectedPaths[p] || suidExpected[base] || strings.HasPrefix(base, "VBox") || strings.HasPrefix(base, "TeamViewer")
}

// ---------------------------------------------------------------------------
// Package history and os-release

var (
	reDpkgLog = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) (install|upgrade|remove|purge|disappear) (\S+)`)
	reDnfLog  = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:?\d{2})?) \S+ --- (\w+):\s+(\S+)`)
	reYumLog  = regexp.MustCompile(`^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}:\d{2}:\d{2}) (\w+):\s+(\S+)`)
)

// PkgEvent is one package-manager history line.
type PkgEvent struct {
	T      time.Time
	Action string // install, upgrade, remove, purge
	Pkg    string
}

// pkgAction maps a manager's verb onto ertrace's; "" means the line is noise
// (configure, obsolete-count, ...).
func pkgAction(verb string) string {
	switch strings.ToLower(verb) {
	case "installed", "install":
		return "install"
	case "upgraded", "updated", "upgrade", "reinstalled":
		return "upgrade"
	case "erased", "removed", "remove", "obsoleted", "disappear":
		return "remove"
	case "purged", "purge":
		return "purge"
	case "downgraded", "downgrade":
		return "downgrade"
	}
	return ""
}

// parseISOLocal reads a timestamp with an optional zone ("-08:00", "+0800",
// "Z"); without one it is taken as local time.
func parseISOLocal(ts, zone string, loc *time.Location) (time.Time, error) {
	switch {
	case zone == "":
		return time.ParseInLocation("2006-01-02T15:04:05", ts, loc)
	case zone == "Z":
		return time.ParseInLocation("2006-01-02T15:04:05Z07:00", ts+"Z", loc)
	case !strings.Contains(zone, ":"):
		zone = zone[:3] + ":" + zone[3:]
	}
	return time.ParseInLocation("2006-01-02T15:04:05Z07:00", ts+zone, loc)
}

// ParsePkgLogLine reads dpkg.log, dnf.rpm.log and (old) yum.log lines.
func ParsePkgLogLine(line string, loc *time.Location, now time.Time) (PkgEvent, bool) {
	if m := reDpkgLog.FindStringSubmatch(line); m != nil {
		t, err := time.ParseInLocation("2006-01-02 15:04:05", m[1]+" "+m[2], loc)
		return PkgEvent{t, pkgAction(m[3]), m[4]}, err == nil && pkgAction(m[3]) != ""
	}
	if m := reDnfLog.FindStringSubmatch(line); m != nil {
		core, zone := m[1], ""
		if len(m[1]) > 19 {
			core, zone = m[1][:19], m[1][19:]
		}
		t, err := parseISOLocal(core, zone, loc)
		return PkgEvent{t, pkgAction(m[2]), m[3]}, err == nil && pkgAction(m[2]) != ""
	}
	if m := reYumLog.FindStringSubmatch(line); m != nil {
		mon, ok := syslogMonths[m[1]]
		day, err1 := strconv.Atoi(m[2])
		clock, err2 := time.ParseInLocation("15:04:05", m[3], loc)
		if !ok || err1 != nil || err2 != nil || pkgAction(m[4]) == "" {
			return PkgEvent{}, false
		}
		t := time.Date(now.Year(), mon, day, clock.Hour(), clock.Minute(), clock.Second(), 0, loc)
		if t.After(now.Add(24 * time.Hour)) {
			t = t.AddDate(-1, 0, 0)
		}
		return PkgEvent{t, pkgAction(m[4]), m[5]}, true
	}
	return PkgEvent{}, false
}

// ParseOSRelease reads /etc/os-release into a map, stripping quotes.
func ParseOSRelease(text string) map[string]string {
	m := map[string]string{}
	for _, raw := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(raw), "=")
		if !ok || len(m) >= 40 || strings.ContainsAny(k, " \t") {
			continue
		}
		m[k] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return m
}

// loginUIDMin is the first uid an interactive account gets; below it are
// service accounts. /etc/login.defs says, 1000 when it does not.
func loginUIDMin(defs string) int {
	for _, line := range strings.Split(defs, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "UID_MIN" {
			if n, err := strconv.Atoi(f[1]); err == nil && n > 0 {
				return n
			}
		}
	}
	return 1000
}

// ---------------------------------------------------------------------------
// Shell commands

var (
	// reShellPrefix names the wrappers that may stand in front of a program.
	reShellPrefix = regexp.MustCompile(`^(?:nice|nohup|env|sudo|exec|flock|setsid|run0|timeout|chrt|taskset|ionice|stdbuf)$`)
	// reInterpreterCmd matches a forced command that is a shell or a downloader.
	reInterpreterCmd = regexp.MustCompile(`(?i)(?:^|[/\s])(?:ba|z|da)?sh\s+-c\b|(?:python\d?|perl|ruby|php)\s+-(?:c|e)\b|\b(?:curl|wget)\b`)
)

// janitors are the programs that legitimately name scratch directories: a
// cron line that cleans /tmp is housekeeping, not a program living there.
var janitors = map[string]bool{"rm": true, "rmdir": true, "find": true, "tmpwatch": true, "tmpreaper": true, "logrotate": true}

// selfReferenceHits name scratch paths or the system's own start-up machinery
// in a way that is ordinary inside a program an administrator may have
// written: an init script talks about /etc/init.d and systemctl all day.
var selfReferenceHits = map[string]bool{"persistence": true, "discovery": true, "hidden_temp_path": true, "account_change": true}

// linesOf splits a small in-memory text into lines.
func linesOf(text string) []string {
	return strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
}

// shellProgram names the program a command line runs: the first word of its
// main simple command, without the wrappers in front of it.
func shellProgram(cmd string) string {
	s := strings.TrimLeft(strings.TrimSpace(cmd), "({")
	for i := 0; i < 3; i++ { // "cd dir && prog" and "test … ; prog" are wrappers
		var before, after string
		var found bool
		if before, after, found = strings.Cut(s, "&&"); !found {
			before, after, found = strings.Cut(s, ";")
		}
		fields := strings.Fields(before)
		if !found || len(fields) == 0 || fields[0] != "cd" && fields[0] != "test" && fields[0] != "[" {
			break
		}
		s = strings.TrimSpace(after)
	}
	for i := 0; i < 12; i++ {
		f := strings.Fields(s)
		if len(f) == 0 {
			return ""
		}
		head := f[0]
		base := path.Base(head)
		if reSysdAssignment.MatchString(head) || reShellPrefix.MatchString(base) {
			// FOO="$(cmd args)" runs cmd: unwrap the substitution so the
			// assignment's value ("/tmp/x.XXXX" out of mktemp) is not taken
			// for the program run.
			if reSysdAssignment.MatchString(head) {
				if i := strings.Index(s, "$("); i >= 0 {
					if inner, ok := parenInner(s[i+2:]); ok && inner != "" {
						s = inner
						continue
					}
				}
			}
			rest := skipWrapperOptions(f[1:], wrapperValueFlags[base])
			if base == "flock" && len(rest) > 0 { // the lock file in front of the command
				rest = rest[1:]
			}
			s = strings.Join(rest, " ")
			continue
		}
		if head == "(" || head == "{" || head == "|" || head == "||" || head == "&" { // a subshell or a pipe
			s = strings.Join(f[1:], " ")
			continue
		}
		return strings.Trim(strings.TrimSuffix(head, ")"), `"'`)
	}
	return ""
}

// parenInner returns the text inside the "$( … )" whose "(" has already been
// consumed, matching nested parentheses, and whether a closing ")" was found.
func parenInner(s string) (string, bool) {
	depth := 1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return strings.TrimSpace(s[:i]), true
			}
		}
	}
	return "", false
}

// lockFile names the tokens that stand for a lock or a PID file rather than a
// program: "flock -n /tmp/job.lock cmd" keeps its lock in the scratch tree.
func lockFile(tok string) bool {
	return strings.HasSuffix(tok, ".lock") || strings.HasSuffix(tok, ".lck") || strings.HasSuffix(tok, "-lock") || strings.HasSuffix(tok, ".pid")
}

// wrapperValueFlags names, per wrapper program, the short options that take
// a separate value ("sudo -u www-data prog"): only those may swallow the
// next word, since "sudo -n prog" leaves the program right behind the option.
var wrapperValueFlags = map[string]string{
	"nice": "n", "timeout": "sk", "sudo": "ugpCDrtT", "flock": "cwEU", "chrt": "p", "taskset": "cp", "ionice": "cnpu",
	"stdbuf": "ioe", "setsid": "wc", "run0": "ug", "env": "uCS",
}

// skipWrapperOptions drops the options of a wrapper program in front of the
// program that is run: "nice -n 5 prog", "timeout 10 prog", "sudo -u www-data
// prog". valueFlags names the short options that take a separate value.
func skipWrapperOptions(rest []string, valueFlags string) []string {
	for len(rest) > 0 && strings.HasPrefix(rest[0], "-") && rest[0] != "-" {
		if len(rest[0]) == 2 && strings.IndexByte(valueFlags, rest[0][1]) >= 0 && len(rest) > 1 {
			rest = rest[2:]
			continue
		}
		rest = rest[1:]
	}
	if len(rest) > 0 && allDigits(rest[0]) { // the duration of timeout
		rest = rest[1:]
	}
	return rest
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// scriptBody returns the commands of a shell script, without comments, the
// shebang and the interpreter's own set-up lines.
func scriptBody(text string) string {
	var out []string
	for _, line := range linesOf(text) {
		t := strings.TrimSpace(line)
		switch {
		case t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ". /lib") || strings.HasPrefix(t, ". /usr"):
			continue
		case strings.HasPrefix(t, "### BEGIN INIT INFO") || strings.HasPrefix(t, "### END INIT INFO"):
			continue
		}
		out = append(out, Clip(t, 200))
		if len(out) >= 12 {
			break
		}
	}
	return strings.Join(out, " ⏎ ")
}

// scriptRisk scores a command or a whole program file without the indicators
// that merely repeat what such text is allowed to say. A single strong
// indicator reaches the 40 a file needs to be called risky; weak ones have to
// add up.
func scriptRisk(text string) int {
	score := 0
	for _, ind := range shellIndicators {
		if !selfReferenceHits[ind.name] && ind.re.MatchString(text) {
			score += ind.w
		}
	}
	return score
}

// withoutRecent drops the one trait a package upgrade sets on every file it
// rewrites, for the files the distribution owns.
func withoutRecent(fl []string) []string {
	var out []string
	for _, f := range fl {
		if f != "recent" {
			out = append(out, f)
		}
	}
	return out
}

func isShellSep(r rune) bool {
	return strings.ContainsRune(" \t\r\n\"'`=;|&<>(){},:", r)
}

// shellParts splits a command line into its simple commands.
func shellParts(cmd string) []string {
	return strings.FieldsFunc(cmd, func(r rune) bool { return r == ';' || r == '&' || r == '|' || r == '\n' })
}

// oddPath reports a scratch or hidden location.
func oddPath(p string) bool {
	return TempLinuxPath(p) || HiddenLinuxPath(p)
}

// oddCommandPath reports a one-line command that names a scratch or hidden
// path, unless every program it runs is housekeeping.
func oddCommandPath(cmd string) bool {
	housekeeping := true
	for _, part := range shellParts(cmd) {
		if prog := shellProgram(part); prog != "" && !janitors[path.Base(prog)] && prog != "cd" && prog != "test" && prog != "[" {
			housekeeping = false
			break
		}
	}
	if housekeeping {
		return false
	}
	for _, tok := range strings.FieldsFunc(cmd, isShellSep) {
		if strings.HasPrefix(tok, "/") && !lockFile(tok) && oddPath(tok) {
			return true
		}
	}
	return false
}

// scriptRunsOddPath reports a program file that changes into, or starts, a
// program from a scratch or hidden location: "cd /tmp && ./x" is the classic
// shape of a dropped start script, and the distribution's own scripts never
// do it (they may well mention /tmp while cleaning it).
func scriptRunsOddPath(text string) bool {
	for _, line := range linesOf(text) {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		for _, part := range shellParts(t) {
			f := strings.Fields(part)
			if len(f) == 0 {
				continue
			}
			if f[0] == "cd" && len(f) > 1 && oddPath(f[1]) {
				return true
			}
			if prog := shellProgram(part); strings.HasPrefix(prog, "/") && oddPath(prog) {
				return true
			}
		}
	}
	return false
}

// forcedCommand returns what an authorized key's command="…" option restricts
// it to, quoted arguments included, or "" when the key is unrestricted.
func forcedCommand(options string) string {
	for _, tok := range sshOptionTokens(options) {
		if v, found := strings.CutPrefix(strings.TrimSpace(tok), `command="`); found {
			cmd, _, _ := sshQuoted(v)
			return cmd
		}
	}
	return ""
}

// sshOptionTokens splits an authorized key's option list at the commas
// outside quotes: each token is a bare option or key="value".
func sshOptionTokens(options string) []string {
	var tokens []string
	start, quoted := 0, false
	for i := 0; i < len(options); i++ {
		switch options[i] {
		case '\\':
			if quoted {
				i++ // an escaped character, never the closing quote
			}
		case '"':
			quoted = !quoted
		case ',':
			if !quoted {
				tokens = append(tokens, options[start:i])
				start = i + 1
			}
		}
	}
	return append(tokens, options[start:])
}

// sshQuoted reads a double-quoted option value up to its closing quote,
// resolving the \" and \\ escapes inside, and returns what follows.
func sshQuoted(s string) (value, rest string, ok bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
				i++
			}
			b.WriteByte(s[i])
		case '"':
			return b.String(), s[i+1:], true
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String(), "", false
}

// oddForcedCommand reports an authorized key restricted to something other
// than a program of the system: rrsync and internal-sftp are harmless, a
// program from the scratch tree, a downloader or an interpreter taking its
// code on the command line is not.
func oddForcedCommand(prog string) bool {
	if prog == "" || strings.Contains(prog, "sftp-server") {
		return false
	}
	return TempLinuxPath(prog) || HiddenLinuxPath(prog) || reInterpreterCmd.MatchString(prog)
}

// reSSHToken matches the sshd_config AuthorizedKeysFile tokens (%h home,
// %U/%u user, %d home of the user running sshd, %l/%c); none of them points
// outside the places OpenSSH normally reads keys from.
var reSSHToken = regexp.MustCompile(`%(h|U|u|d|l|c)`)

// ordinaryAuthorizedKeysFile reports the places OpenSSH itself looks in.
// After the %-tokens are dropped, "%h/.ssh/authorized_keys" leaves a leading
// slash in front of the home-relative ".ssh/" form.
func ordinaryAuthorizedKeysFile(p string) bool {
	p = reSSHToken.ReplaceAllString(p, "")
	return p == "" || strings.HasPrefix(p, ".ssh/") || strings.HasPrefix(p, "/.ssh/") ||
		strings.HasPrefix(p, "/etc/ssh/") || strings.HasPrefix(p, "/usr/local/etc/ssh/") ||
		strings.HasPrefix(p, "/etc/openssh/")
}

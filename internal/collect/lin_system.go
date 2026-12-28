//go:build linux

package collect

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// agentPrefixes are the start of the comm names of host-security, EDR and
// monitoring daemons. /proc reports only the first 15 characters of a name,
// so they are matched as prefixes, case-insensitively.
var agentPrefixes = []string{
	"aliyun-service", "aegis", "aliyundun", "ydservice", "ydlive", "ydedr", "barad_agent", "argusagent", "sgagent",
	"tat_agent", "secu-tcs-agent", "bdagent", "cloudmonitor", "clamd", "clamscan", "freshclam", "ossec", "wazuh-agent",
	"osqueryd", "auditbeat", "filebeat", "falcon-sensor", "amagent", "cbagent", "nessusagent", "td-agent", "fluentd",
	"datadog", "ddagent", "newrelic-infra", "zabbix_agentd", "telegraf", "collectd", "monit", "rkhunter", "chkrootkit",
	"hipsdaemon", "hipstray", "wsctrl", "usysdiag", "qqpcrtp", "qqpctray", "zhudongfangyu", "360safe", "entbaseclien",
	"entclient", "entdaemon", "ulsvc", "skyguard", "edr", "csclient", "kavfs", "ksafe", "sophos", "mcafee", "crowdstrike",
}

// agentPattern names the agent a process belongs to, or "".
func agentPattern(comm string) string {
	low := strings.ToLower(comm)
	for _, p := range agentPrefixes {
		if strings.HasPrefix(low, p) {
			return p
		}
	}
	return ""
}

var (
	reHistoryOff = regexp.MustCompile(`(?i)(history\s+-c\b|unset\s+HISTFILE|HISTFILE=/dev/null|set\s+\+o\s+history|HISTSIZE=["']?0|HISTFILESIZE=["']?0)`)
	rePathAssign = regexp.MustCompile(`(?i)^\s*(?:export\s+)?PATH\s*=\s*["']?([^"'\s]*)`)
	reSELinuxMod = regexp.MustCompile(`(?m)^\s*SELINUX\s*=\s*(\w+)`)
	// reAuditLogPath matches the login/audit logs a cover-up wants to empty.
	reAuditLogPath = regexp.MustCompile(`/var/log/(auth\.log|secure|wtmp|btmp|syslog|messages|lastlog)`)
)

// CollectSystem gathers host facts and security configuration. Its map feeds
// the report header and the model's environment context.
func CollectSystem(c *Ctx) (*Result, error) {
	m := map[string]any{}
	var fs []Finding
	add := func(cat, title, detail string, sev Severity, conf Confidence) {
		fs = append(fs, Finding{Module: "system", Category: cat, Title: title, Detail: Clip(detail, 600),
			Severity: sev, Confidence: conf, Score: sev.Rank() * 20})
	}

	if osr := ParseOSRelease(string(procRead("/etc/os-release", 64<<10))); len(osr) > 0 {
		m["distro"] = osr["PRETTY_NAME"]
		if osr["ID"] != "" {
			m["distro_id"] = strings.TrimSpace(osr["ID"] + " " + osr["VERSION_ID"])
		}
	}
	if bt := bootTime(); !bt.IsZero() {
		m["boot_time"] = bt.Format(time.RFC3339)
		m["uptime_hours"] = int(time.Since(bt).Hours())
	}
	m["pid_max"] = pidMax()
	m["init"] = textFile("/proc/1/comm", 64)
	m["virtualization"] = virtualization()
	m["container"] = inContainer()

	running := runningNames(c)
	sshdRunning := running["sshd"]+running["sshd-session"] > 0
	if running["auditd"] == 0 {
		add(CatEnvironment, "auditd 未运行", "进程列表中没有 auditd：登录、提权与命令执行没有内核审计记录可查", SevLow, ConfMedium)
	}

	// How the host can be entered.
	conf := sshdConfig()
	m["sshd"] = map[string]any{
		"running": sshdRunning, "port": strings.Join(conf.Port, ","), "permit_root_login": conf.PermitRootLogin,
		"password_authentication": conf.PasswordAuthentication, "authorized_keys_file": strings.Join(conf.AuthorizedKeysFile, " "),
	}
	if sshdRunning {
		switch conf.PermitRootLogin {
		case "yes":
			add(CatInitialAccess, "sshd 允许 root 用密码登录", "PermitRootLogin yes：root 账号可以被直接爆破", SevMedium, ConfHigh)
		case "prohibit-password", "without-password":
			add(CatEnvironment, "sshd 允许 root 用密钥登录", "PermitRootLogin "+conf.PermitRootLogin+"：拿到 root 的私钥即可直接登录", SevLow, ConfHigh)
		}
		if conf.PasswordAuthentication == "yes" {
			add(CatEnvironment, "SSH 允许密码认证", "PasswordAuthentication yes：可以被在线爆破", SevLow, ConfHigh)
		}
	}
	if conf.PermitEmptyPasswords == "yes" {
		add(CatInitialAccess, "SSH 允许空密码登录", "PermitEmptyPasswords yes", SevHigh, ConfHigh)
	}
	for _, kf := range conf.AuthorizedKeysFile {
		if !ordinaryAuthorizedKeysFile(kf) {
			add(CatPersistence, "sshd 公钥文件被指向异常路径", "AuthorizedKeysFile "+kf+"：后门公钥可以藏在任何文件里", SevHigh, ConfHigh)
			break
		}
	}
	if conf.AuthorizedKeysCommand != "" {
		add(CatPersistence, "sshd 配置了 AuthorizedKeysCommand", "AuthorizedKeysCommand "+conf.AuthorizedKeysCommand+"：公钥由一个外部程序提供", SevMedium, ConfMedium)
	}

	// Anti-forensics: a logrotate job that truncates a login/audit log is how
	// an intruder keeps the trail short. The distribution's own jobs rotate,
	// they do not empty.
	if names, _ := filepath.Glob("/etc/logrotate.d/*"); len(names) > 0 {
		for _, name := range names {
			b, err := ReadFileCap(name, 64<<10)
			if err != nil {
				continue
			}
			txt := string(b)
			if strings.Contains(txt, "truncate") && reAuditLogPath.MatchString(txt) {
				add(CatDefenseEvasion, "logrotate 被配置为清空审计日志", name+" 含 truncate 指令并指向 /var/log/auth.log / wtmp / btmp 等登录审计日志", SevMedium, ConfHigh)
			}
		}
	}
	if running["rsyslogd"] == 0 && running["syslogd"] == 0 {
		// rsyslog not running means the auth log stops growing: a common
		// cover-up step (systemctl stop rsyslog).
		add(CatDefenseEvasion, "系统日志服务(rSyslog)未运行", "进程列表中没有 rsyslogd/syslogd：auth.log 与 syslog 不再增长，登录与提权记录会留空", SevMedium, ConfMedium)
	}

	// Mandatory access control.
	if b := procRead("/sys/fs/selinux/enforce", 16); b != nil {
		enforcing := strings.TrimSpace(string(b)) == "1"
		m["selinux_enforcing"] = enforcing
		if !enforcing {
			add(CatDefenseEvasion, "SELinux 处于宽容模式", "/sys/fs/selinux/enforce=0：策略违规只记录、不拦截", SevMedium, ConfHigh)
		}
	} else if cfg := string(procRead("/etc/selinux/config", 16384)); cfg != "" {
		mode := strings.ToLower(submatch(reSELinuxMod.FindStringSubmatch(cfg), 1))
		m["selinux"] = mode
		if mode == "disabled" {
			add(CatDefenseEvasion, "SELinux 已被禁用", "/etc/selinux/config: SELINUX=disabled", SevMedium, ConfHigh)
		}
	}
	if b := procRead("/sys/module/apparmor/parameters/enabled", 16); b != nil {
		enabled := strings.HasPrefix(strings.ToLower(strings.TrimSpace(string(b))), "y")
		m["apparmor"] = enabled
		if !enabled && fileExists("/etc/apparmor") {
			add(CatDefenseEvasion, "AppArmor 已被禁用", "系统安装了 AppArmor（/etc/apparmor 存在），但内核参数显示其未启用", SevMedium, ConfHigh)
		}
	}

	// Firewall. Reading the rules needs root; without it the report says so.
	fw, fwOK := "", false
	if out, ok := runTool(c, "iptables-save", nil, 64<<10); ok {
		fw, fwOK = out, true
	}
	if out, ok := runTool(c, "nft", []string{"list", "ruleset"}, 64<<10); ok {
		fw, fwOK = fw+"\n# nft ruleset\n"+out, true
	}
	if fwOK {
		m["firewall_rules"] = Clip(fw, 6000)
		if !strings.Contains(fw, "-A INPUT") && !strings.Contains(fw, "hook input") && !strings.Contains(fw, "chain input") {
			add(CatEnvironment, "主机防火墙没有入站规则", "iptables/nftables 中没有任何 INPUT 链规则，所有监听端口对可达网络开放", SevLow, ConfMedium)
		}
	} else {
		m["firewall_rules"] = "未知：需要 root 权限，或未安装 iptables/nftables"
	}

	// Login scripts: a switched-off history or a writable PATH entry is a
	// persistence and anti-forensics technique in one.
	var initFiles []string
	for _, f := range []string{"/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zsh/zshenv", "/etc/zsh/zprofile",
		"/etc/zsh/zshrc", "/etc/environment", "/etc/bash.bashrc.local"} {
		if fileExists(f) {
			initFiles = append(initFiles, f)
		}
	}
	if names, _ := filepath.Glob("/etc/profile.d/*.sh"); len(names) > 0 {
		initFiles = append(initFiles, names...)
	}
	if c.Opts.Privileged {
		initFiles = append(initFiles, "/root/.bashrc", "/root/.bash_profile", "/root/.profile")
	}
	sort.Strings(initFiles)
	for _, f := range initFiles {
		b, err := ReadFileCap(f, 256<<10)
		if err != nil {
			continue // absent: nothing to read, not a gap
		}
		for _, line := range strings.Split(string(b), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || t[0] == '#' {
				continue
			}
			if reHistoryOff.MatchString(t) {
				add(CatDefenseEvasion, "登录脚本关闭了命令历史", f+": "+Clip(t, 160), SevMedium, ConfHigh)
			}
			if mm := rePathAssign.FindStringSubmatch(t); mm != nil {
				// An empty PATH element means the current directory.
				for _, dir := range strings.Split(mm[1], ":") {
					if dir == "" || dir == "." || scratchDir(dir+"/") || strings.HasPrefix(dir, "/run/user/") {
						add(CatPersistence, "PATH 中包含可写目录", f+": PATH 含 "+dash(dir)+"，放在其中的同名程序会顶替系统命令", SevMedium, ConfMedium)
					}
				}
			}
		}
	}

	sysctl := map[string]string{}
	for _, k := range []string{"kernel/kptr_restrict", "kernel/dmesg_restrict", "kernel/modules_disabled",
		"kernel/yama/ptrace_scope", "kernel/unprivileged_userns_clone", "user/max_user_namespaces", "fs/protected_symlinks"} {
		if v := textFile("/proc/sys/"+k, 64); v != "" {
			sysctl[k] = v
		}
	}
	m["sysctl"] = sysctl

	// Package activity inside the window.
	counts, recent, manager := map[string]int{}, []string{}, ""
	for _, f := range []string{"/var/log/dpkg.log", "/var/log/dpkg.log.1", "/var/log/dnf.rpm.log", "/var/log/dnf.rpm.log.1", "/var/log/yum.log"} {
		if !fileExists(f) {
			continue
		}
		if manager == "" {
			manager = map[bool]string{true: "dpkg", false: "rpm"}[strings.Contains(f, "dpkg")]
		}
		fileLines(c, f, func(line string) {
			e, ok := ParsePkgLogLine(line, time.Local, time.Now())
			if !ok || !c.InWindow(e.T) {
				return
			}
			counts[e.Action]++
			if len(recent) < 80 {
				recent = append(recent, e.T.Format("01-02 15:04")+" "+e.Action+" "+e.Pkg)
			}
		})
	}
	m["pkg_manager"] = manager
	m["pkg_changes_in_window"] = counts
	m["recent_installs"] = recent

	// What third-party eyes were on the host.
	var agents []string
	for comm := range running {
		if p := agentPattern(comm); p != "" {
			agents = append(agents, p)
		}
	}
	agents = Uniq(agents, 40)
	sort.Strings(agents)
	m["security_agents"] = agents
	if len(agents) == 0 && sshdRunning {
		add(CatEnvironment, "未发现安全或监控类代理", "进程列表中没有主机安全、EDR 或监控类程序：攻击者的操作不会留下第三方告警", SevInfo, ConfMedium)
	}
	return ModuleResult("system", "system.json", m, fs), nil
}

// submatch returns capture i of a regexp match, or "".
func submatch(m []string, i int) string {
	if i < len(m) {
		return m[i]
	}
	return ""
}

// sshdConfig reads /etc/ssh/sshd_config and its drop-in directory. OpenSSH
// keeps the first value it meets for a keyword, and the stock layout includes
// the drop-ins before the main body, so they are read first.
func sshdConfig() SSHConf {
	var c SSHConf
	merge := func(text string) {
		d := ParseSSHConfig(text)
		set := func(dst *string, v string) {
			if *dst == "" {
				*dst = v
			}
		}
		set(&c.PermitRootLogin, d.PermitRootLogin)
		set(&c.PasswordAuthentication, d.PasswordAuthentication)
		set(&c.PermitEmptyPasswords, d.PermitEmptyPasswords)
		set(&c.PubkeyAuthentication, d.PubkeyAuthentication)
		set(&c.AuthorizedKeysCommand, d.AuthorizedKeysCommand)
		set(&c.AllowTcpForwarding, d.AllowTcpForwarding)
		c.AuthorizedKeysFile = append(c.AuthorizedKeysFile, d.AuthorizedKeysFile...)
		c.Port = append(c.Port, d.Port...)
		c.ListenAddress = append(c.ListenAddress, d.ListenAddress...)
	}
	if names, _ := filepath.Glob("/etc/ssh/sshd_config.d/*.conf"); len(names) > 0 {
		sort.Strings(names)
		for _, name := range names {
			if b, err := ReadFileCap(name, 256<<10); err == nil {
				merge(string(b))
			}
		}
	}
	if b, err := ReadFileCap("/etc/ssh/sshd_config", 512<<10); err == nil {
		merge(string(b))
	}
	// OpenSSH's built-in defaults.
	set := func(dst *string, v string) {
		if *dst == "" {
			*dst = v
		}
	}
	set(&c.PermitRootLogin, "prohibit-password")
	set(&c.PasswordAuthentication, "yes")
	set(&c.PermitEmptyPasswords, "no")
	set(&c.PubkeyAuthentication, "yes")
	if len(c.AuthorizedKeysFile) == 0 {
		c.AuthorizedKeysFile = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}
	}
	return c
}

// virtualization names the hypervisor when the host is a guest.
func virtualization() string {
	for p, name := range map[string]string{"/proc/xen": "xen", "/proc/vz": "openvz", "/proc/bc": "virtuozzo"} {
		if fileExists(p) {
			return name
		}
	}
	v := textFile("/sys/class/dmi/id/sys_vendor", 128)
	for _, k := range []struct{ needle, name string }{
		{"VMware", "vmware"}, {"QEMU", "kvm"}, {"Red Hat", "kvm"}, {"VirtualBox", "virtualbox"}, {"Microsoft", "hyper-v"},
		{"Xen", "xen"}, {"Amazon", "kvm"}, {"Google", "kvm"}, {"Parallels", "parallels"}, {"innotek", "virtualbox"},
	} {
		if strings.Contains(v, k.needle) {
			return k.name
		}
	}
	if v != "" {
		return strings.ToLower(v)
	}
	return ""
}

// inContainer names the container runtime when ertrace runs inside a container.
func inContainer() string {
	if fileExists("/.dockerenv") {
		return "docker"
	}
	if cg := ParseCgroup(textFile("/proc/1/cgroup", 4096)); cg.Container != "" {
		return "container:" + cg.Container
	}
	return ""
}

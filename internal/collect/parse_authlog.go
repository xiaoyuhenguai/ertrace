package collect

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Auth logs come in two timestamp styles: classic syslog (no year, local
// time) and ISO 8601 as printed by journalctl.
var (
	reAuthISO = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:[.,]\d+)?(Z|[+-]\d{2}:?\d{2})?\s+\S+\s+([\w./-]+)(?:\[(\d+)\])?:\s+(.*)$`)
	reAuthSys = regexp.MustCompile(`^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+\S+\s+([\w./-]+)(?:\[(\d+)\])?:\s+(.*)$`)
)

var (
	reSSHAccepted = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port (\d+)`)
	reSSHFailed   = regexp.MustCompile(`^Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)`)
	reSSHInvalid  = regexp.MustCompile(`^Invalid user (\S+) from (\S+)(?: port (\d+))?`)
	reSSHPreauth  = regexp.MustCompile(`^(?:Connection closed|Disconnected|Received disconnect|Unable to negotiate|Connection reset|banner exchange|kex_exchange_identification)\b.*?\bby (?:authenticating user (\S+) )?(\S+)(?: port (\d+))?`)
	reSSHMaxAuth  = regexp.MustCompile(`^error: maximum authentication attempts exceeded for (?:invalid user )?(\S+) from (\S+) port`)
	reSSHNotAllow = regexp.MustCompile(`^User (\S+) from (\S+) not allowed because (.*)`)
	reSSHPamFail  = regexp.MustCompile(`^pam_unix\(sshd:auth\): authentication failure;.*?rhost=(\S+)(?:\s+user=(\S+))?`)
	reSSHSession  = regexp.MustCompile(`^pam_unix\(sshd:session\): session opened for user ([^\s(]+)`)
	reSSHListen   = regexp.MustCompile(`^Server listening on (\S+) port (\d+)`)
	reSSHBadModes = regexp.MustCompile(`^Authentication refused: bad ownership or modes for (?:directory|file) (\S+)`)
	reSSHHostKey  = regexp.MustCompile(`^error: Could not load host key: (\S+)`)
	reSSHRootRef  = regexp.MustCompile(`^ROOT LOGIN REFUSED(?: from (\S+))?`)

	reSudoOK  = regexp.MustCompile(`^(\S+)\s*:\s*TTY=(\S*)\s*;\s*PWD=(.*?)\s*;\s*USER=(\S+)\s*;(?:\s*TSID=\S+\s*;)?(?:\s*ENV=.*?\s*;)?\s*COMMAND=(.*)$`)
	reSudoCmd = regexp.MustCompile(`USER=(\S+)\s*;\s*COMMAND=(.*)$`)
	reSudoWho = regexp.MustCompile(`^(\S+)\s*:\s*(.*)$`)

	reSuOK      = regexp.MustCompile(`^\(to (\S+)\) (\S+) on (\S+)`)
	reSuFail    = regexp.MustCompile(`^FAILED su for (\S+) by (\S+)`)
	reSuPamFail = regexp.MustCompile(`^pam_unix\(su(?:-l)?:auth\): authentication failure; logname=(\S*).*?ruser=(\S*).*?user=(\S+)`)

	reUserAdd   = regexp.MustCompile(`new user: name=([^,\s]+), UID=(\d+), GID=(\d+), home=([^,\s]+), shell=([^,\s]+)`)
	reUserDel   = regexp.MustCompile(`(?:delete|remove) (?:user|group) '?([\w.-]+)'?`)
	reUserMod   = regexp.MustCompile(`change (?:user|account) '?([\w.-]+)'?`)
	reChage     = regexp.MustCompile(`change age of '?([\w.-]+)'? by '?([\w.-]+)'?`)
	rePasswdChg = regexp.MustCompile(`password for '?([\w.-]+)'? changed by '?([\w.-]+)'?`)
	reGpasswd   = regexp.MustCompile(`user '?([\w.-]+)'? (added|removed) by '?([\w.-]+)'? (?:to|from) group '?([\w.-]+)'?`)
	reGroupAdd  = regexp.MustCompile(`new group: name=(\S+), GID=(\d+)`)

	reCronCMD   = regexp.MustCompile(`^\((\S+)\) CMD \((.*)\)$`)
	reNewSess   = regexp.MustCompile(`^New session \S+ of user (\S+)\.`)
	reSegfault  = regexp.MustCompile(`segfault at (\S+) ip (\S+)(?: sp \S+)? error \d+(?: in (\S+))?`)
	reOOM       = regexp.MustCompile(`Out of memory(?: \([^)]*\))?: (?:Out of memory|Killed process (\d+) \(([^)]+)\))`)
	reSynFlood  = regexp.MustCompile(`possible SYN flooding on port (\d+)`)
	reF2B       = regexp.MustCompile(`\[(\S+)\] (Ban|Unban) (\S+)`)
	reDenyHosts = regexp.MustCompile(`^refused connect from (\S+)`)
)

var syslogMonths = map[string]time.Month{
	"Jan": time.January, "Feb": time.February, "Mar": time.March, "Apr": time.April,
	"May": time.May, "Jun": time.June, "Jul": time.July, "Aug": time.August,
	"Sep": time.September, "Oct": time.October, "Nov": time.November, "Dec": time.December,
}

// ParseAuthLine parses one line from auth.log / secure / journalctl sshd+sudo
// output. It returns nil when the line has no timestamp or no security value.
func ParseAuthLine(line string, loc *time.Location, now time.Time) *Event {
	var t time.Time
	var tag, msg string
	if m := reAuthISO.FindStringSubmatch(line); m != nil {
		ts := m[1] + "T" + m[2]
		var err error
		switch z := m[3]; {
		case z == "":
			t, err = time.ParseInLocation("2006-01-02T15:04:05", ts, loc)
		case z == "Z":
			t, err = time.ParseInLocation("2006-01-02T15:04:05Z07:00", ts+"Z", loc)
		default:
			if !strings.Contains(z, ":") {
				z = z[:3] + ":" + z[3:]
			}
			t, err = time.ParseInLocation("2006-01-02T15:04:05Z07:00", ts+z, loc)
		}
		if err != nil {
			return nil
		}
		tag, msg = m[4], m[6]
	} else if m := reAuthSys.FindStringSubmatch(line); m != nil {
		mon, ok := syslogMonths[m[1]]
		if !ok {
			return nil
		}
		day, err1 := strconv.Atoi(m[2])
		clock, err2 := time.ParseInLocation("15:04:05", m[3], loc)
		if err1 != nil || err2 != nil {
			return nil
		}
		t = time.Date(now.Year(), mon, day, clock.Hour(), clock.Minute(), clock.Second(), 0, loc)
		if t.After(now.Add(24 * time.Hour)) {
			t = t.AddDate(-1, 0, 0) // log entry from last year
		}
		tag, msg = m[4], m[6]
	} else {
		return nil
	}

	switch tag {
	case "sshd", "sshd-session", "sshd-auth":
		tag = "sshd"
	case "systemd-logind":
		tag = "logind"
	case "CRON", "CROND":
		tag = "cron"
	case "run-parts":
		return nil
	}
	if strings.HasPrefix(tag, "fail2ban") { // fail2ban.actions, fail2ban.jail, ...
		tag = "fail2ban"
	}

	e := &Event{T: t, Src: tag, Kind: "other", Sev: SevInfo, Msg: Clip(msg, 400)}
	setSrc := func(tok string) {
		if ip := ipStr(tok); ip != "" {
			e.IP = ip
		} else {
			e.Host = tok
		}
	}

	switch tag {
	case "sshd":
		switch {
		case reSSHAccepted.MatchString(msg):
			g := reSSHAccepted.FindStringSubmatch(msg)
			e.Kind, e.User = "logon_ok", g[2]
			setSrc(g[3])
			e.Data = map[string]string{"auth": g[1], "port": g[4]}
			if g[2] == "root" && e.IP != "" {
				e.Sev = SevLow
			}
			e.Msg = "SSH 登录成功 方式=" + g[1] + " 账号=" + g[2] + " 来源=" + dash(e.IP)
		case reSSHFailed.MatchString(msg):
			g := reSSHFailed.FindStringSubmatch(msg)
			e.Kind, e.Sev, e.User = "logon_fail", SevLow, g[2]
			setSrc(g[3])
			e.Msg = "SSH 登录失败 方式=" + g[1] + " 账号=" + g[2] + " 来源=" + dash(e.IP)
		case reSSHInvalid.MatchString(msg):
			g := reSSHInvalid.FindStringSubmatch(msg)
			e.Kind, e.Sev, e.User = "logon_fail", SevLow, g[1]
			setSrc(g[2])
			e.Msg = "SSH 登录失败(无效用户) 用户=" + g[1] + " 来源=" + dash(e.IP)
		case reSSHMaxAuth.MatchString(msg):
			g := reSSHMaxAuth.FindStringSubmatch(msg)
			e.Kind, e.Sev, e.User = "logon_fail", SevLow, g[1]
			setSrc(g[2])
			e.Msg = "SSH 超过最大认证次数 账号=" + g[1] + " 来源=" + dash(e.IP)
		case reSSHPamFail.MatchString(msg):
			g := reSSHPamFail.FindStringSubmatch(msg)
			e.Kind, e.Sev = "logon_fail", SevLow
			e.User = g[2]
			setSrc(g[1])
			e.Msg = "SSH 认证失败(pam) 账号=" + dash(g[2]) + " 来源=" + dash(e.IP)
		case reSSHNotAllow.MatchString(msg):
			g := reSSHNotAllow.FindStringSubmatch(msg)
			e.Kind, e.Sev, e.User = "ssh_denied", SevLow, g[1]
			setSrc(g[2])
			e.Msg = "SSH 拒绝登录(策略) 用户=" + g[1] + " 来源=" + dash(e.IP) + " 原因=" + Clip(g[3], 80)
		case reSSHPreauth.MatchString(msg):
			g := reSSHPreauth.FindStringSubmatch(msg)
			e.Kind, e.Sev, e.User = "ssh_preauth", SevInfo, g[1]
			setSrc(g[2])
			e.Msg = "SSH 连接在认证前断开 来源=" + dash(e.IP) + " " + Clip(strings.Fields(msg)[0], 40)
		case reSSHSession.MatchString(msg):
			g := reSSHSession.FindStringSubmatch(msg)
			e.Kind, e.User = "session_opened", g[1]
			e.Msg = "SSH 会话开启 账号=" + g[1]
		case reSSHListen.MatchString(msg):
			g := reSSHListen.FindStringSubmatch(msg)
			e.Kind, e.Sev = "service_restart", SevLow
			e.Msg = "sshd 开始监听 " + g[1] + ":" + g[2]
		case reSSHBadModes.MatchString(msg):
			g := reSSHBadModes.FindStringSubmatch(msg)
			e.Kind, e.Sev = "ssh_config_error", SevMedium
			e.Msg = "SSH 认证被拒(密钥文件权限异常) " + g[1]
		case reSSHHostKey.MatchString(msg):
			g := reSSHHostKey.FindStringSubmatch(msg)
			e.Kind, e.Sev = "ssh_config_error", SevMedium
			e.Msg = "sshd 无法加载主机密钥(可能被篡改) " + g[1]
		case reSSHRootRef.MatchString(msg):
			g := reSSHRootRef.FindStringSubmatch(msg)
			e.Kind, e.Sev = "ssh_denied", SevLow
			setSrc(g[1])
			e.Msg = "root 直接登录被拒 来源=" + dash(e.IP)
		default:
			return nil
		}
	case "sudo":
		if g := reSudoOK.FindStringSubmatch(msg); g != nil {
			caller, target, cmd := g[1], g[4], Redact(strings.TrimSpace(g[5]))
			_, score := ShellRisk(cmd)
			e.Kind, e.User = "sudo_ok", caller
			e.Data = map[string]string{"sudo_user": target, "command": Clip(cmd, 300), "pwd": Clip(g[3], 120)}
			e.Sev = RiskSev(score)
			e.Msg = "sudo 提权 " + caller + " → " + target + " 命令=" + Clip(cmd, 300)
		} else if HasAny(msg, "not allowed", "NOT in sudoers", "incorrect password", "sorry, you must have a tty") {
			if g := reSudoCmd.FindStringSubmatch(msg); g != nil {
				w := reSudoWho.FindStringSubmatch(msg)
				caller := "?"
				if w != nil {
					caller = w[1]
				}
				cmd := Redact(strings.TrimSpace(g[2]))
				e.Kind, e.Sev, e.User = "sudo_denied", SevMedium, caller
				e.Data = map[string]string{"sudo_user": g[1], "command": Clip(cmd, 300)}
				e.Msg = "sudo 被拒 " + caller + " → " + g[1] + " 命令=" + Clip(cmd, 200)
			} else {
				return nil
			}
		} else {
			return nil
		}
	case "su":
		switch {
		case reSuOK.MatchString(msg):
			g := reSuOK.FindStringSubmatch(msg)
			e.Kind, e.Sev, e.User = "su_ok", SevLow, g[2]
			e.Data = map[string]string{"su_to": g[1], "tty": g[3]}
			e.Msg = "su 切换 " + g[2] + " → " + g[1]
		case reSuFail.MatchString(msg):
			g := reSuFail.FindStringSubmatch(msg)
			e.Kind, e.Sev, e.User = "su_fail", SevMedium, g[2]
			e.Msg = "su 失败 " + g[2] + " → " + g[1]
		case reSuPamFail.MatchString(msg):
			g := reSuPamFail.FindStringSubmatch(msg)
			e.Kind, e.Sev, e.User = "su_fail", SevMedium, g[2]
			e.Msg = "su 认证失败 " + dash(g[2]) + " → " + dash(g[3])
		default:
			return nil
		}
	case "useradd", "adduser", "userdel", "usermod", "groupadd", "groupdel", "gpasswd", "passwd", "chage", "chpasswd", "newusers":
		e.Kind, e.Sev = "account_change", SevMedium
		switch {
		case tag == "useradd" || tag == "adduser":
			if g := reUserAdd.FindStringSubmatch(msg); g != nil {
				e.Sev = SevHigh
				e.Data = map[string]string{"user": g[1], "uid": g[2], "home": g[4], "shell": g[5]}
				e.Msg = "新用户创建 " + g[1] + " uid=" + g[2] + " shell=" + g[5]
			} else {
				return nil
			}
		case tag == "userdel" || tag == "groupdel":
			g := reUserDel.FindStringSubmatch(msg)
			if g == nil {
				return nil
			}
			e.Msg = "用户/组删除 " + dash(g[1])
		case tag == "groupadd":
			g := reGroupAdd.FindStringSubmatch(msg)
			if g == nil {
				return nil
			}
			e.Msg = "新用户组创建 " + dash(g[1]) + " gid=" + dash(g[2])
		case tag == "gpasswd":
			g := reGpasswd.FindStringSubmatch(msg)
			if g == nil {
				return nil
			}
			e.Msg = "组成员变更 用户=" + g[1] + " 动作=" + g[2] + " 组=" + g[4] + " 操作者=" + g[3]
		case tag == "passwd" || tag == "chpasswd":
			g := rePasswdChg.FindStringSubmatch(msg)
			if g == nil {
				return nil
			}
			e.Msg = "口令变更 用户=" + g[1] + " 操作者=" + g[2]
		case tag == "chage":
			g := reChage.FindStringSubmatch(msg)
			if g == nil {
				return nil
			}
			e.Msg = "账号有效期变更 用户=" + g[1] + " 操作者=" + g[2]
		default:
			g := reUserMod.FindStringSubmatch(msg)
			if g == nil {
				return nil
			}
			e.Msg = "账号属性修改 用户=" + g[1]
		}
	case "cron":
		g := reCronCMD.FindStringSubmatch(msg)
		if g == nil {
			return nil
		}
		// A cron line may legitimately talk about /etc/cron or systemctl; only
		// what stays odd once that vocabulary is discounted raises the score.
		score := scriptRisk(Redact(strings.TrimSpace(g[2])))
		e.Kind, e.User = "cron_run", g[1]
		e.Sev = RiskSev(score)
		e.Msg = "定时任务执行 用户=" + g[1] + " 命令=" + Clip(Redact(g[2]), 300)
	case "logind":
		g := reNewSess.FindStringSubmatch(msg)
		if g == nil {
			return nil
		}
		e.Kind, e.User = "session_opened", g[1]
		e.Msg = "本地会话开启 用户=" + g[1]
	case "kernel":
		switch {
		case reOOM.MatchString(msg):
			g := reOOM.FindStringSubmatch(msg)
			e.Kind, e.Sev = "oom_kill", SevLow
			e.Msg = "OOM 杀死进程 pid=" + dash(g[1]) + " 名称=" + dash(g[2])
		case reSegfault.MatchString(msg):
			g := reSegfault.FindStringSubmatch(msg)
			e.Kind, e.Sev = "segfault", SevLow
			e.Msg = "段错误 进程=" + dash(g[3])
		case reSynFlood.MatchString(msg):
			g := reSynFlood.FindStringSubmatch(msg)
			e.Kind, e.Sev = "syn_flood", SevMedium
			e.Msg = "疑似 SYN 洪水攻击 端口=" + g[1]
		default:
			return nil
		}
	case "fail2ban":
		g := reF2B.FindStringSubmatch(msg)
		if g == nil {
			return nil
		}
		e.Kind, e.Sev = "ban", SevMedium
		if g[2] == "Unban" {
			e.Kind, e.Sev = "unban", SevLow
		}
		e.IP = ipStr(g[3])
		e.Msg = "fail2ban " + g[2] + " " + g[3] + " (" + g[1] + ")"
	case "sshd-denied", "xinetd", "inetd":
		g := reDenyHosts.FindStringSubmatch(msg)
		if g == nil {
			return nil
		}
		e.Kind, e.Sev = "ssh_denied", SevLow
		setSrc(g[1])
		e.Msg = "连接被拒绝 来源=" + dash(e.IP)
	default:
		return nil
	}
	return e
}

//go:build linux

package collect

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// authLogs are the text logs that record logins, privilege changes, account
// changes and cron runs. Which of them exist depends on the distribution.
var authLogs = []string{"/var/log/auth.log", "/var/log/secure", "/var/log/cron", "/var/log/messages", "/var/log/syslog",
	"/var/log/fail2ban.log"}

// authLogTailMB caps how much of each authentication log is copied into the
// package as evidence; the digest reads the full -log-mb tail.
const authLogTailMB = 5

// CollectEvents digests the authentication logs, the login accounting files
// (wtmp, btmp) and, where no auth log exists, the journal. Every record goes
// to disk as JSON; only counts and the few that matter stay in memory.
func CollectEvents(c *Ctx) (*Result, error) {
	in, err := newEventIngest(c)
	if err != nil {
		return nil, err
	}
	sum := in.sum
	now := time.Now()
	hasAuthLog := false
	// Anti-forensics: a log that vanished or was emptied is itself evidence.
	// The check is kept here because this collector is the one that knows the
	// log's size and whether its rotations exist.
	var logFindings []Finding
	noteMissingLog := func(path, why string) {
		logFindings = append(logFindings, Finding{
			Module: "events", Category: CatDefenseEvasion, Title: "登录审计日志缺失或被清空: " + path,
			Detail: why, Severity: SevHigh, Confidence: ConfMedium, Score: 65,
			Subjects: []string{"event:log_missing", path}, Evidence: path,
		})
	}
	if _, err := os.Stat("/var/log/wtmp"); os.IsNotExist(err) && (fileExists("/var/log/auth.log") || fileExists("/var/run/utmp")) {
		// wtmp is created on the first login; a host that has a login log but
		// no wtmp has had its login accounting removed.
		noteMissingLog("/var/log/wtmp", "系统有登录日志，但 /var/log/wtmp 不存在：登录记录被人为删除（wtmp 在首个登录时自动创建）")
	}
	if _, err := os.Stat("/var/log/btmp"); os.IsNotExist(err) && fileExists("/var/log/auth.log") {
		noteMissingLog("/var/log/btmp", "/var/log/auth.log 存在但 /var/log/btmp 不存在：失败登录记录被删除")
	}

	// wtmp and btmp first: they are cheap and the auth logs, with their
	// rotations, can spend the whole budget.
	for _, f := range []struct {
		path   string
		failed bool
	}{{"/var/log/wtmp", false}, {"/var/log/btmp", true}} {
		stat := ChanStat{Name: f.path}
		if err := readWTMP(c, in, &stat, f.path, f.failed); err != nil {
			if os.IsNotExist(err) {
				stat.Error = "不存在"
			} else {
				stat.Error = ErrText(err)
				c.Skip("登录记录 "+f.path, ErrText(err))
			}
		}
		sum.Sources = append(sum.Sources, stat)
	}

	for _, path := range authLogs {
		if c.Err() != nil {
			c.Skip("登录日志", "时间预算用尽，其余日志未读取")
			break
		}
		stat := ChanStat{Name: path}
		if !fileExists(path) {
			stat.Error = "不存在" // not a gap: distributions differ in what they keep
			sum.Sources = append(sum.Sources, stat)
			continue
		}
		hasAuthLog = hasAuthLog || path == "/var/log/auth.log" || path == "/var/log/secure"
		for i, f := range append([]string{path}, rotations(path, 2)...) {
			before := in.ew.Dropped
			_, _, err := TailLines(c, f, int64(c.Opts.LogMB)<<20, func(line []byte) error {
				if ev := ParseAuthLine(string(line), time.Local, now); ev != nil {
					in.add(&stat, ev)
				}
				return nil
			})
			if err != nil {
				if os.IsPermission(err) {
					c.Skip("登录日志 "+f, "权限不足（建议以 root 运行）")
				} else if !os.IsNotExist(err) {
					c.Fail("登录日志 "+f, err)
				}
				if stat.Error == "" {
					stat.Error = ErrText(err)
				}
			}
			if i > 0 {
				stat.Dropped += in.ew.Dropped - before
			}
		}
		if stat.Error == "" || stat.Events > 0 {
			// A copy of the tail travels with the package for the analyst.
			dst := filepath.Join(c.Root, "logs", "auth", evidenceName(path))
			if _, _, err := SaveTail(c, path, dst, authLogTailMB<<20); err != nil && !os.IsNotExist(err) {
				c.Skip("登录日志副本 "+path, ErrText(err))
			}
		}
		sum.Sources = append(sum.Sources, stat)
	}

	// A host that keeps its logs only in the journal still gets read.
	if !hasAuthLog {
		if _, ok := SystemTool("journalctl"); ok {
			readJournal(c, in, now)
		} else {
			c.Skip("登录日志", "系统没有 auth.log / secure，也没有 journalctl：登录与提权记录不可读")
		}
	}
	// auth.log truncated: the file has records, but the journal still holds
	// sshd records from a time the file should have covered. A rotated log
	// loses its head legitimately; a host whose rsyslog was installed after
	// the earliest sshd journal record has a late auth.log for a good reason.
	// Require: no rotation, a gap of 10+ minutes, and rsyslog was already
	// running then (its earliest journal record is not after the gap).
	if fileExists("/var/log/auth.log") && len(rotations("/var/log/auth.log", 1)) == 0 {
		firstLine := firstAuthLogTime("/var/log/auth.log", time.Local, now)
		if !firstLine.IsZero() && !c.Window.IsZero() && firstLine.After(c.Window) {
			if _, ok := SystemTool("journalctl"); ok {
				rsyslogStart := journalUnitStart(c, "rsyslog")
				// If rsyslog only started around the first auth.log line, its
				// absence earlier explains the gap; otherwise the file was cut.
				explained := !rsyslogStart.IsZero() && !rsyslogStart.Before(firstLine.Add(-5*time.Minute))
				if !explained {
					args := []string{"--no-pager", "-q", "-n", "1", "-o", "short-iso",
						"--until", firstLine.Add(-10 * time.Minute).Format("2006-01-02 15:04:05"),
						"_COMM=sshd-session", "_COMM=sshd", "_COMM=sshd-auth"}
					if out, ok := runTool(c, "journalctl", args, 1<<20); ok && strings.TrimSpace(out) != "" {
						noteMissingLog("/var/log/auth.log", "auth.log 最早一条记录是 "+firstLine.Format("2006-01-02 15:04:05")+
							"，但 journald 中 10 分钟前仍有 sshd 记录：登录日志被人为清空（truncate）")
					}
				}
			}
		}
	}
	in.finish()
	findings := append(findingsFromAlerts(in.alert), logFindings...)
	return ModuleResult("events", "events.json", sum, findings), nil
}

// journalUnitStart returns the time of the earliest journal record of a unit,
// or the zero time when the journal has none. It is used to tell a late
// rsyslog installation (auth.log legitimately starts late) from a truncated
// auth.log (the journal has records from much earlier).
func journalUnitStart(c *Ctx, unit string) time.Time {
	out, ok := runTool(c, "journalctl", []string{"--no-pager", "-q", "-o", "short-iso", "-u", unit}, 1<<20)
	if !ok {
		return time.Time{}
	}
	for _, line := range strings.Split(out, "\n") {
		if t, ok := authLineTime(line, time.Local, time.Now()); ok {
			return t
		}
	}
	return time.Time{}
}

// firstAuthLogTime returns the timestamp of the oldest record in an auth log:
// the first line that starts with a timestamp, whether or not the rest of the
// line is a security event this collector parses.
func firstAuthLogTime(path string, loc *time.Location, now time.Time) time.Time {
	f, err := os.Open(path)
	if err != nil {
		return time.Time{}
	}
	defer f.Close()
	buf := make([]byte, 128<<10)
	n, _ := f.Read(buf)
	for _, line := range strings.Split(string(buf[:n]), "\n") {
		if t, ok := authLineTime(line, loc, now); ok {
			return t
		}
	}
	return time.Time{}
}

// authLineTime parses just the timestamp at the head of an auth-log line.
func authLineTime(line string, loc *time.Location, now time.Time) (time.Time, bool) {
	if m := reAuthISO.FindStringSubmatch(line); m != nil {
		ts := m[1] + "T" + m[2]
		switch z := m[3]; {
		case z == "":
			if t, err := time.ParseInLocation("2006-01-02T15:04:05", ts, loc); err == nil {
				return t, true
			}
		case z == "Z":
			if t, err := time.ParseInLocation("2006-01-02T15:04:05Z", ts+"Z", loc); err == nil {
				return t, true
			}
		default:
			if !strings.Contains(z, ":") {
				z = z[:3] + ":" + z[3:]
			}
			if t, err := time.ParseInLocation("2006-01-02T15:04:05Z07:00", ts+z, loc); err == nil {
				return t, true
			}
		}
	}
	if m := reAuthSys.FindStringSubmatch(line); m != nil {
		mon, ok := syslogMonths[m[1]]
		if !ok {
			return time.Time{}, false
		}
		day, err1 := strconv.Atoi(m[2])
		clock, err2 := time.ParseInLocation("15:04:05", m[3], loc)
		if err1 != nil || err2 != nil {
			return time.Time{}, false
		}
		t := time.Date(now.Year(), mon, day, clock.Hour(), clock.Minute(), clock.Second(), 0, loc)
		if t.After(now.Add(24 * time.Hour)) {
			t = t.AddDate(-1, 0, 0)
		}
		return t, true
	}
	return time.Time{}, false
}

// readJournal asks systemd for the ssh, sudo and account records of the window.
func readJournal(c *Ctx, in *eventIngest, now time.Time) {
	path, _ := SystemTool("journalctl")
	stat := ChanStat{Name: "journalctl"}
	base := []string{"--no-pager", "-q", "-o", "short-iso", "-n", "400000"}
	if !c.Window.IsZero() {
		base = append(base, "--since", c.Window.Format("2006-01-02 15:04:05"))
	}
	queries := [][]string{
		{"_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth"},
		{"_COMM=sudo", "_COMM=su"},
		{"_COMM=crond", "_COMM=cron", "_COMM=useradd", "_COMM=usermod", "_COMM=userdel", "_COMM=passwd", "_COMM=systemd-logind"},
		{"_COMM=fail2ban-server"},
	}
	for _, q := range queries {
		if c.Err() != nil {
			break
		}
		before := in.ew.Dropped
		err := RunStream(c, path, append(append([]string{}, base...), q...), func(line []byte) error {
			if ev := ParseAuthLine(string(line), time.Local, now); ev != nil {
				in.add(&stat, ev)
			}
			return nil
		})
		if err != nil {
			if stat.Error == "" {
				stat.Error = ErrText(err)
			}
			c.Skip("journalctl "+strings.Join(q, " "), ErrText(err))
		}
		stat.Dropped += in.ew.Dropped - before
	}
	in.sum.Sources = append(in.sum.Sources, stat)
}

// readWTMP digests a wtmp (logins and boots) or btmp (failed logins) file. The
// files grow without bound, so only the last 64 MB are read, aligned to the
// record size the file itself turns out to use.
func readWTMP(c *Ctx, in *eventIngest, stat *ChanStat, path string, failed bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 64<<20 {
		size := wtmpRecSizeOf(f)
		f.Seek(st.Size()-int64(64<<20-((64<<20)%size)), 0)
	}
	before := in.ew.Dropped
	_ = ParseWTMP(f, func(e WtmpEntry) error {
		if c.Err() != nil {
			return errStopWalk
		}
		var ev *Event
		ip := ipStr(e.Addr)
		if ip == "" {
			ip = ipStr(e.Host)
		}
		switch {
		case e.Type == utBootTime:
			ev = &Event{T: e.Time, Src: "wtmp", Kind: "os_start", Sev: SevInfo, Msg: "系统启动"}
		case e.Type != utUserProcess || e.User == "":
			return nil // agetty's LOGIN records and the like are not logins
		case failed:
			ev = &Event{T: e.Time, Src: "btmp", Kind: "logon_fail", Sev: SevLow, IP: ip, User: e.User,
				Msg: "登录失败(账号或口令错误) 账号=" + dash(e.User) + " 终端=" + dash(e.Line) + " 来源=" + dash(ip)}
		default:
			ev = &Event{T: e.Time, Src: "wtmp", Kind: "logon_ok", Sev: SevInfo, IP: ip, User: e.User,
				Msg: "登录成功 账号=" + dash(e.User) + " 终端=" + dash(e.Line) + " 来源=" + dash(ip)}
			if e.User == "root" && ip != "" {
				ev.Sev = SevLow
			}
		}
		in.add(stat, ev)
		return nil
	})
	stat.Dropped = in.ew.Dropped - before
	return nil
}

// evidenceName turns a log path into a file name for the package.
func evidenceName(path string) string {
	return strings.TrimPrefix(strings.ReplaceAll(path, "/", "_"), "_")
}

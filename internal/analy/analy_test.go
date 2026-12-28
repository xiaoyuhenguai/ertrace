package analy

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"ertrace/internal/collect"
)

func proc(pid, ppid int, name, exe string, flags ...string) *collect.Process {
	return &collect.Process{PID: pid, PPID: ppid, Name: name, Exe: exe, Flags: flags}
}

func TestScoreProcess(t *testing.T) {
	const sys = `C:\Windows\System32\`
	services := proc(30, 0, "services.exe", sys+"services.exe")
	cmd := proc(100, 10, "cmd.exe", sys+"cmd.exe")
	winword := proc(10, 1, "winword.exe", `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`)
	loose := proc(200, 30, "backdoor.exe", `C:\Windows\System32\backdoor.exe`)
	svchost := proc(8, 30, "svchost.exe", sys+"svchost.exe")
	svchost.Service = "netsvcs"
	cases := []struct {
		name       string
		p, parent  *collect.Process
		serviceMap bool
		wantScore  int
		wantReason string
	}{
		{"temp dir", proc(1, 0, "x.exe", `C:\Users\a\AppData\Local\Temp\x.exe`, "temp_dir", "unsigned"), nil, true, 47, "临时"},
		{"explorer and cmd: a weak signal only", cmd, proc(10, 1, "explorer.exe", sys+"explorer.exe"), true, 8, "explorer.exe"},
		{"office spawns an interpreter", cmd, winword, true, 55, "winword.exe"},
		{"services.exe child that is no service", loose, services, true, 40, "未注册为服务"},
		{"same child, service inventory unreadable", loose, services, false, 0, ""},
		{"lsass must not have children", proc(7, 60, "dump.exe", `C:\Temp\dump.exe`), proc(60, 0, "lsass.exe", sys+"lsass.exe"), true, 40, "lsass.exe"},
		{"svchost that is a registered service", svchost, services, true, 0, ""},
	}
	for _, c := range cases {
		reasons, score, _ := ScoreProcess(c.p, c.parent, c.serviceMap)
		if score != c.wantScore {
			t.Errorf("%s: score = %d, want %d (%v)", c.name, score, c.wantScore, reasons)
		}
		if c.wantScore > 0 && !strings.Contains(strings.Join(reasons, " "), c.wantReason) {
			t.Errorf("%s: reasons = %v, want one mentioning %q", c.name, reasons, c.wantReason)
		}
		if c.wantScore == 0 && len(reasons) != 0 {
			t.Errorf("%s: unexpected reasons %v", c.name, reasons)
		}
	}
}

func TestRunProfilesSources(t *testing.T) {
	now := time.Now()
	out := &collect.Output{
		Meta: &collect.Meta{Host: "web01", WindowStart: collect.TimePtr(now.Add(-7 * 24 * time.Hour))},
		Results: []*collect.Result{
			{Module: "processes", Data: &collect.Processes{Count: 3, Items: []collect.Process{
				*proc(4242, 1, "update.exe", `/tmp/.update/update.exe`, "temp_dir", "exe_missing"),
				*proc(500, 1, "chrome.exe", `/opt/google/chrome/chrome`),
			}}},
			{Module: "persistence", Data: &collect.Persistence{Items: []collect.Persist{
				{Kind: "cron", Name: "root", Location: "/etc/cron.d/sys", Command: "/tmp/.update/update.exe", Flags: []string{"cron_temp"}},
			}}},
			{Module: "network", Data: &collect.Network{Connections: []collect.Conn{
				{Proto: "tcp", Remote: "198.51.100.7:443", State: "established", PID: 4242, Proc: "update.exe"},
				{Proto: "tcp", Remote: "198.51.100.7:443", State: "established", PID: 500, Proc: "chrome.exe"},
				{Proto: "tcp", Remote: "192.168.1.1:443", State: "established", PID: 500},
			}}},
			{Module: "events", Data: &collect.EventSummary{
				IPs: []collect.IPStat{
					{IP: "203.0.113.9", First: now.Add(-2 * time.Hour), Last: now, Fail: 120, OK: 1,
						Kinds: map[string]int{"logon_fail": 120, "logon_ok": 1}, Users: []string{"root", "admin"}},
					{IP: "198.51.100.4", First: now.Add(-time.Hour), Last: now, Fail: 2, OK: 0, Kinds: map[string]int{"logon_fail": 2}},
				},
			}},
		},
	}
	an := Run(out)
	if len(an.AttackerIPs) != 2 {
		t.Fatalf("attacker ips = %+v", an.AttackerIPs)
	}
	brute, c2 := an.AttackerIPs[0], an.AttackerIPs[1]
	if brute.IP != "203.0.113.9" || brute.Severity != collect.SevCritical || !hasRole(brute, "brute_force") || !hasRole(brute, "entry") {
		t.Errorf("brute force profile = %+v", brute)
	}
	if !hasRole(c2, "c2") || !strings.Contains(strings.Join(c2.Evidence, " "), "pid=4242") {
		t.Errorf("c2 profile = %+v", c2)
	}
	if len(an.InternalIPs) != 0 {
		t.Errorf("a gateway with one connection became an internal suspect: %+v", an.InternalIPs)
	}
	if an.Risk.Level != collect.SevCritical || !an.Risk.Compromised || an.Risk.Confidence != collect.ConfHigh {
		t.Errorf("risk = %+v", an.Risk)
	}
	if !strings.Contains(an.Risk.Summary, "203.0.113.9") {
		t.Errorf("summary does not name the top source: %q", an.Risk.Summary)
	}
}

func hasRole(p IPProfile, role string) bool {
	for _, r := range p.Roles {
		if r == role {
			return true
		}
	}
	return false
}

func TestRunFlagsPersistenceAccountsAndFiles(t *testing.T) {
	now := time.Now()
	out := &collect.Output{
		Meta: &collect.Meta{Host: "h", WindowStart: collect.TimePtr(now.Add(-24 * time.Hour))},
		Results: []*collect.Result{
			{Module: "persistence", Data: &collect.Persistence{Items: []collect.Persist{
				{Kind: "cron", Name: "root", Location: "/etc/cron.d/sys", Command: "/tmp/.sys/kthread", Flags: []string{"cron_temp", "recent"}, KeyTime: collect.TimePtr(now)},
				{Kind: "systemd", Name: "ssh.service", Location: "/lib/systemd/system/ssh.service", Command: "/usr/sbin/sshd -D"},
			}}},
			{Module: "accounts", Data: &collect.Accounts{Items: []collect.Account{
				{Name: "toor", UID: "0", Flags: []string{"uid0_duplicate"}},
				{Name: "ubuntu", UID: "1000", Shell: "/bin/bash"},
			}}},
			{Module: "files", Data: &collect.Files{Items: []collect.FileItem{
				{Path: "/usr/bin/[u^vm]", Reasons: []string{"lookalike_command"}, Mtime: collect.TimePtr(now)},
				{Path: "/var/log/syslog", Reasons: []string{"writable_exec"}},
			}}},
			{Module: "web", Data: &collect.WebResult{Webshells: []collect.FileItem{
				{Path: "/var/www/html/uploads/x.php", Score: 90, Reasons: []string{"eval($_POST)"}, Mtime: collect.TimePtr(now)},
			}}},
		},
	}
	an := Run(out)
	want := map[string]collect.Severity{
		"persistence": collect.SevHigh, "account": collect.SevCritical, "file": collect.SevHigh, "webshell": collect.SevCritical,
	}
	seen := map[string]bool{}
	for _, e := range an.Entities {
		sev, ok := want[e.Type]
		if !ok {
			t.Errorf("unexpected entity %s %s", e.Type, e.Name)
			continue
		}
		seen[e.Type] = true
		if e.Severity != sev {
			t.Errorf("%s %s severity = %s (score %d), want %s", e.Type, e.Name, e.Severity, e.Score, sev)
		}
	}
	for _, f := range an.Findings {
		if f.Severity == "" || f.Severity.Rank() < collect.SevMedium.Rank() {
			t.Errorf("finding %q carries severity %q", f.Title, f.Severity)
		}
	}
	for typ := range want {
		if !seen[typ] {
			t.Errorf("no %s entity was produced", typ)
		}
	}
	// The plain systemd unit and the ordinary account stay out.
	for _, e := range an.Entities {
		if strings.Contains(e.Name, "ssh.service") || e.Name == "ubuntu" || strings.Contains(e.Name, "syslog") {
			t.Errorf("benign item flagged: %+v", e)
		}
	}
	kinds := map[string]bool{}
	for _, it := range an.Timeline {
		kinds[it.Kind] = true
	}
	for _, k := range []string{"persistence", "file", "webshell"} {
		if !kinds[k] {
			t.Errorf("timeline lacks %s: %+v", k, an.Timeline)
		}
	}
}

func TestCapTimelineKeepsSevereAndRecent(t *testing.T) {
	base := time.Now()
	var items []Item
	for i := 0; i < 1000; i++ {
		sev := collect.SevInfo
		switch {
		case i == 3, i == 777:
			sev = collect.SevCritical
		case i%7 == 0:
			sev = collect.SevMedium
		}
		items = append(items, Item{T: base.Add(time.Duration(i) * time.Second), Sev: sev, Msg: strconv.Itoa(i)})
	}
	kept := capTimeline(items, 50)
	if len(kept) != 50 {
		t.Fatalf("kept %d items", len(kept))
	}
	keptMsg := map[string]bool{}
	for _, it := range kept {
		keptMsg[it.Msg] = true
	}
	// Both critical lines and the newest medium ones survive; the oldest medium
	// line and an unremarkable recent info line give way.
	for _, want := range []string{"3", "777", "994"} {
		if !keptMsg[want] {
			t.Errorf("item %s was dropped", want)
		}
	}
	for _, gone := range []string{"0", "999"} {
		if keptMsg[gone] {
			t.Errorf("item %s should have been dropped", gone)
		}
	}
	for i := 1; i < len(kept); i++ {
		if kept[i-1].T.After(kept[i].T) {
			t.Fatal("order was not preserved")
		}
	}
}

func TestCleanHostVerdict(t *testing.T) {
	an := Run(&collect.Output{Meta: &collect.Meta{Host: "clean"}})
	if len(an.Entities) != 0 || len(an.AttackerIPs) != 0 || len(an.Findings) != 0 {
		t.Errorf("an empty collection produced findings: %+v", an)
	}
	if an.Risk.Level != collect.SevInfo || an.Risk.Compromised || an.Risk.Confidence != collect.ConfLow {
		t.Errorf("risk = %+v", an.Risk)
	}
	if !strings.Contains(an.Risk.Summary, "不等于未被入侵") {
		t.Errorf("summary = %q", an.Risk.Summary)
	}
}

func TestSeverityThresholds(t *testing.T) {
	cases := map[int]collect.Severity{69: collect.SevHigh, 70: collect.SevCritical, 45: collect.SevHigh, 44: collect.SevMedium, 25: collect.SevMedium, 24: collect.SevLow, 10: collect.SevLow, 9: collect.SevInfo}
	for score, want := range cases {
		if got := severityOf(score); got != want {
			t.Errorf("severityOf(%d) = %s, want %s", score, got, want)
		}
	}
}

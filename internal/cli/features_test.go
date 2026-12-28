package cli

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ertrace/internal/analy"
	"ertrace/internal/collect"
	"ertrace/internal/sigma"
)

func fakeCollectors() []collect.Collector {
	names := []string{"system", "processes", "files", "history", "exec_traces", "events"}
	out := make([]collect.Collector, 0, len(names))
	for _, n := range names {
		out = append(out, collect.Collector{Name: n, Timeout: time.Second, Run: func(*collect.Ctx) (*collect.Result, error) { return nil, nil }})
	}
	return out
}

func namesOf(cols []collect.Collector) string {
	var out []string
	for _, c := range cols {
		out = append(out, c.Name)
	}
	return strings.Join(out, ",")
}

func TestSelectCollectors(t *testing.T) {
	all := fakeCollectors()
	cases := []struct {
		profile, list, want string
		wantErr             bool
	}{
		{"", "", "system,processes,files,history,exec_traces,events", false},
		{"full", "", "system,processes,files,history,exec_traces,events", false},
		{"quick", "", "system,processes,events", false},
		{"", "events,processes", "processes,events", false},
		{"quick", "files", "files", false},
		{"", "nope", "", true},
		{"bogus", "", "", true},
		{"", ",", "", true},
	}
	for _, c := range cases {
		got, err := selectCollectors(all, c.profile, c.list)
		if c.wantErr {
			if err == nil {
				t.Errorf("profile=%q collectors=%q: expected error", c.profile, c.list)
			}
			continue
		}
		if err != nil {
			t.Errorf("profile=%q collectors=%q: %v", c.profile, c.list, err)
			continue
		}
		if namesOf(got) != c.want {
			t.Errorf("profile=%q collectors=%q: got %s, want %s", c.profile, c.list, namesOf(got), c.want)
		}
	}
}

func TestWriteTimelineCSV(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "timeline.csv")
	t1 := time.Date(2026, 12, 1, 8, 0, 0, 0, time.Local)
	t2 := t1.Add(2 * time.Hour)
	an := &analy.Result{Timeline: []analy.Item{
		{T: t2, Kind: "logon_fail", Sev: collect.SevMedium, Src: "Security/4625", IP: "203.0.113.9", User: "admin", Msg: "登录失败, 密码错误"},
		{T: t1, Kind: "process", Sev: collect.SevHigh, Src: "processes", Msg: "可疑进程启动 powershell.exe"},
	}}
	if err := writeTimelineCSV(path, an); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 3 || raw[0] != 0xEF || raw[1] != 0xBB || raw[2] != 0xBF {
		t.Fatal("missing UTF-8 BOM")
	}
	rows, err := csv.NewReader(strings.NewReader(string(raw[3:]))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows = %d, want 3", len(rows))
	}
	if strings.Join(rows[0], ",") != "time,severity,kind,source,ip,user,message" {
		t.Errorf("header = %v", rows[0])
	}
	if rows[1][0] != "2026-12-01 08:00:00" || rows[1][1] != "high" || rows[1][2] != "process" {
		t.Errorf("first row = %v", rows[1])
	}
	if rows[2][6] != "登录失败, 密码错误" || rows[2][4] != "203.0.113.9" {
		t.Errorf("second row = %v", rows[2])
	}
}

func TestApplySigma(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	ev := collect.Event{
		T: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC), Src: "Security/4625", Kind: "logon_fail",
		Sev: collect.SevMedium, IP: "203.0.113.9", Msg: "登录失败", Data: map[string]string{"TargetUserName": "administrator"},
	}
	b, _ := json.Marshal(&ev)
	if err := os.WriteFile(filepath.Join(dir, "logs", "events.jsonl"), append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	rulesDir := filepath.Join(dir, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "event.yml"), []byte(`
title: Failed Logon For Admin
id: event-1
level: high
detection:
    sel:
        EventID: 4625
        TargetUserName: administrator
    condition: sel
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "proc.yml"), []byte(`
title: Encoded PowerShell
id: proc-1
level: critical
detection:
    sel:
        Image|endswith: '\powershell.exe'
        CommandLine|contains: '-enc'
    condition: sel
`), 0o644); err != nil {
		t.Fatal(err)
	}
	rs, err := sigma.LoadDir(rulesDir)
	if err != nil {
		t.Fatal(err)
	}
	out := &collect.Output{
		Results: []*collect.Result{
			{Module: "processes", Data: &collect.Processes{Items: []collect.Process{
				{Name: "powershell.exe", Exe: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, Cmdline: `powershell.exe -enc ZQBj`, User: `CORP\alice`},
			}}},
		},
	}
	n := applySigma(dir, rs, out)
	if n != 2 {
		t.Fatalf("hits = %d, want 2", n)
	}
	if len(out.Findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(out.Findings))
	}
	sev := map[string]collect.Severity{}
	for _, f := range out.Findings {
		if f.Module != "sigma" || f.Score == 0 {
			t.Errorf("bad finding: %+v", f)
		}
		sev[f.Title] = f.Severity
	}
	if sev["Sigma 命中: Failed Logon For Admin"] != collect.SevHigh {
		t.Errorf("event rule severity = %v", sev)
	}
	if sev["Sigma 命中: Encoded PowerShell"] != collect.SevCritical {
		t.Errorf("process rule severity = %v", sev)
	}
}

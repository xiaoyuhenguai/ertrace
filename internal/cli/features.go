package cli

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"ertrace/internal/analy"
	"ertrace/internal/collect"
	"ertrace/internal/sigma"
)

// profileSkip lists the modules a profile leaves out. An empty profile and
// "full" run every collector.
var profileSkip = map[string]map[string]bool{
	"":      nil,
	"full":  nil,
	"quick": {"files": true, "history": true, "exec_traces": true},
}

// selectCollectors applies -profile and -collectors to the registry. An
// explicit -collectors list wins over -profile; unknown names are an error so a
// typo cannot silently drop a module from the package.
func selectCollectors(all []collect.Collector, profile, list string) ([]collect.Collector, error) {
	p := strings.ToLower(strings.TrimSpace(profile))
	skip, ok := profileSkip[p]
	if !ok {
		return nil, fmt.Errorf("未知 profile %q，可选: full, quick", profile)
	}
	known := map[string]bool{}
	for _, c := range all {
		known[c.Name] = true
	}
	var want map[string]bool
	if strings.TrimSpace(list) != "" {
		want = map[string]bool{}
		for _, part := range strings.Split(list, ",") {
			name := strings.ToLower(strings.TrimSpace(part))
			if name == "" {
				continue
			}
			if !known[name] {
				return nil, fmt.Errorf("未知采集模块 %q，可选: %s", name, strings.Join(collectorNames(all), ", "))
			}
			want[name] = true
		}
		if len(want) == 0 {
			return nil, fmt.Errorf("-collectors 中没有有效的模块名")
		}
	}
	var out []collect.Collector
	for _, c := range all {
		if want != nil {
			if want[c.Name] {
				out = append(out, c)
			}
			continue
		}
		if skip != nil && skip[c.Name] {
			continue
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("没有可执行的采集模块")
	}
	return out, nil
}

// sigmaHit aggregates every match of one rule into a single finding.
type sigmaHit struct {
	rule    *sigma.Rule
	count   int
	first   time.Time
	last    time.Time
	samples []string
	ips     []string
}

// applySigma matches Sigma rules against collected events, running processes
// and command histories. Each rule produces at most one finding, appended to
// out.Findings before analy.Run so it takes part in the risk verdict.
func applySigma(work string, rs *sigma.RuleSet, out *collect.Output) int {
	if rs == nil || rs.Len() == 0 || out == nil {
		return 0
	}
	hits := map[*sigma.Rule]*sigmaHit{}
	var order []*sigmaHit
	total := 0
	record := func(fields map[string]string, where string, t time.Time, ip string) {
		for _, r := range rs.Match(fields) {
			total++
			h := hits[r]
			if h == nil {
				h = &sigmaHit{rule: r}
				hits[r] = h
				order = append(order, h)
			}
			h.count++
			if !t.IsZero() {
				if h.first.IsZero() || t.Before(h.first) {
					h.first = t
				}
				if t.After(h.last) {
					h.last = t
				}
			}
			if len(h.samples) < 3 {
				h.samples = append(h.samples, collect.Clip(where, 160))
			}
			if ip != "" {
				h.ips = collect.AppendBounded(h.ips, ip, 8)
			}
		}
	}

	// 1. Normalized event records streamed to logs/events.jsonl.
	if f, err := os.Open(filepath.Join(work, "logs", "events.jsonl")); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 256<<10), 4<<20)
		for sc.Scan() {
			line := sc.Bytes()
			if len(line) == 0 {
				continue
			}
			var ev collect.Event
			if json.Unmarshal(line, &ev) != nil {
				continue
			}
			record(eventSigmaFields(&ev), fmt.Sprintf("%s %s", ev.Src, collect.Clip(ev.Msg, 120)), ev.T, ev.IP)
		}
		f.Close()
	}

	// 2. Running processes and command histories.
	for _, r := range out.Results {
		switch d := r.Data.(type) {
		case *collect.Processes:
			for i := range d.Items {
				p := &d.Items[i]
				fields := map[string]string{
					"image": p.Exe, "commandline": p.Cmdline, "user": p.User,
					"parentimage": p.Parent, "processname": p.Name,
					"pid": fmt.Sprint(p.PID), "ppid": fmt.Sprint(p.PPID),
				}
				t := time.Time{}
				if p.Start != nil {
					t = *p.Start
				}
				record(fields, fmt.Sprintf("进程 %s: %s", p.Name, collect.Clip(p.Cmdline, 100)), t, "")
			}
		case *collect.Histories:
			for _, h := range d.Items {
				for _, line := range h.Suspicious {
					fields := map[string]string{"commandline": line, "user": h.User, "source": h.Source}
					record(fields, "命令历史 "+h.Source+": "+collect.Clip(line, 100), time.Time{}, "")
				}
			}
		}
	}

	for _, h := range order {
		sev, score := sigmaSeverity(h.rule.Level)
		t := h.last
		if t.IsZero() {
			t = h.first
		}
		name := h.rule.ID
		if name == "" {
			name = h.rule.File
		}
		f := collect.Finding{
			Module: "sigma", Category: sigmaCategory(h.rule.Tags),
			Title:    "Sigma 命中: " + h.rule.Title,
			Detail:   fmt.Sprintf("规则 %s 命中 %d 次；样例: %s", name, h.count, strings.Join(h.samples, " | ")),
			Severity: sev, Confidence: collect.ConfMedium, Score: score,
			Evidence: fmt.Sprintf("rule=%s file=%s level=%s", name, h.rule.File, h.rule.Level),
			IPs:      h.ips,
		}
		if !t.IsZero() {
			f.Time = &t
		}
		if h.rule.Description != "" {
			f.Subjects = []string{collect.Clip(h.rule.Description, 200)}
		}
		out.Findings = append(out.Findings, f)
	}
	return total
}

// eventSigmaFields flattens a normalized event into Sigma field names.
func eventSigmaFields(ev *collect.Event) map[string]string {
	m := make(map[string]string, len(ev.Data)+9)
	for k, v := range ev.Data {
		m[k] = v
	}
	if i := strings.LastIndexByte(ev.Src, '/'); i >= 0 {
		m["channel"] = sigmaChannelName(ev.Src[:i])
		m["eventid"] = ev.Src[i+1:]
	} else {
		m["channel"] = sigmaChannelName(ev.Src)
	}
	m["src"] = ev.Src
	m["kind"] = ev.Kind
	m["message"] = ev.Msg
	if ev.Host != "" {
		m["computer"] = ev.Host
	}
	if ev.User != "" {
		m["user"] = ev.User
	}
	if ev.Rec != "" {
		m["recordnumber"] = ev.Rec
	}
	return m
}

// sigmaChannelName maps ertrace's short channel tags back to the full Windows
// channel names used by Sigma rules.
func sigmaChannelName(tag string) string {
	switch tag {
	case "Sysmon":
		return "Microsoft-Windows-Sysmon/Operational"
	case "PowerShell":
		return "Microsoft-Windows-PowerShell/Operational"
	case "TaskScheduler":
		return "Microsoft-Windows-TaskScheduler/Operational"
	case "WMI-Activity":
		return "Microsoft-Windows-WMI-Activity/Operational"
	case "Windows Defender":
		return "Microsoft-Windows-Windows Defender/Operational"
	case "WinRM":
		return "Microsoft-Windows-WinRM/Operational"
	}
	return tag
}

func sigmaSeverity(level string) (collect.Severity, int) {
	switch strings.ToLower(level) {
	case "critical":
		return collect.SevCritical, 85
	case "high":
		return collect.SevHigh, 65
	case "medium":
		return collect.SevMedium, 40
	case "low":
		return collect.SevLow, 15
	}
	return collect.SevInfo, 5
}

// sigmaCategory derives a lifecycle category from the rule's attack.* tags.
func sigmaCategory(tags []string) string {
	joined := strings.ToLower(strings.Join(tags, " "))
	switch {
	case strings.Contains(joined, "persistence"):
		return collect.CatPersistence
	case strings.Contains(joined, "privilege_escalation"):
		return collect.CatPrivEsc
	case strings.Contains(joined, "defense_evasion"):
		return collect.CatDefenseEvasion
	case strings.Contains(joined, "credential_access"):
		return collect.CatCredential
	case strings.Contains(joined, "discovery"):
		return collect.CatDiscovery
	case strings.Contains(joined, "lateral_movement"):
		return collect.CatLateral
	case strings.Contains(joined, "command_and_control"):
		return collect.CatC2
	case strings.Contains(joined, "impact"):
		return collect.CatImpact
	case strings.Contains(joined, "initial_access"):
		return collect.CatInitialAccess
	}
	return collect.CatExecution
}

// writeTimelineCSV exports the reconstructed timeline as UTF-8 CSV (with a
// BOM so Excel opens Chinese text correctly). Rows are ordered by time.
func writeTimelineCSV(path string, an *analy.Result) error {
	if an == nil {
		return nil
	}
	items := append([]analy.Item(nil), an.Timeline...)
	sort.SliceStable(items, func(i, j int) bool { return items[i].T.Before(items[j].T) })
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if _, err := f.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		f.Close()
		return err
	}
	w := csv.NewWriter(f)
	_ = w.Write([]string{"time", "severity", "kind", "source", "ip", "user", "message"})
	for _, it := range items {
		ts := ""
		if !it.T.IsZero() {
			ts = it.T.Local().Format("2006-01-02 15:04:05")
		}
		sev := string(it.Sev)
		if sev == "" {
			sev = string(collect.SevInfo)
		}
		_ = w.Write([]string{ts, sev, it.Kind, it.Src, it.IP, it.User, it.Msg})
	}
	w.Flush()
	if err := w.Error(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

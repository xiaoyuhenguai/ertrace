// Package report shapes analysis output for people and for the online model:
// a token-budgeted summary.json, an offline Markdown report, and the DeepSeek
// client that turns the summary into a tracing report.
package report

import (
	"bytes"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"

	"ertrace/internal/analy"
	"ertrace/internal/collect"
)

// Summary is the single document handed to the online model and kept in the
// evidence package for anyone who wants to paste it into another AI.
type Summary struct {
	Meta        *collect.Meta       `json:"meta"`
	Risk        analy.Risk          `json:"risk"`
	Findings    []collect.Finding   `json:"key_findings"`
	AttackerIPs []analy.IPProfile   `json:"attacker_ips"`
	InternalIPs []analy.IPProfile   `json:"internal_ips,omitempty"`
	Entities    []analy.Entity      `json:"suspicious_entities"`
	Timeline    []analy.Item        `json:"timeline"`
	Processes   ProcessView         `json:"processes"`
	Network     *NetworkView        `json:"network,omitempty"`
	Sessions    []collect.Session   `json:"sessions,omitempty"`
	Accounts    []collect.Account   `json:"accounts,omitempty"`
	Persistence []collect.Persist   `json:"persistence,omitempty"`
	ExecTraces  []collect.ExecTrace `json:"execution_traces,omitempty"`
	Files       []collect.FileItem  `json:"suspicious_files,omitempty"`
	Events      *EventView          `json:"events,omitempty"`
	Web         *collect.WebResult  `json:"web,omitempty"`
	History     []collect.History   `json:"command_history,omitempty"`
	Kernel      *collect.KernelInfo `json:"kernel,omitempty"`
	IOC         []collect.IOCMatch  `json:"ioc_matches,omitempty"`
	System      map[string]any      `json:"system,omitempty"`
	Skipped     []collect.Skip      `json:"skipped_items,omitempty"`
}

// ProcessView shows flagged processes in full and the rest as names.
type ProcessView struct {
	Count   int                  `json:"count"`
	Hidden  []collect.HiddenProc `json:"hidden,omitempty"`
	Flagged []collect.Process    `json:"flagged"`
	Others  []string             `json:"other_names"`
}

// NetworkView is the live network state with process names attached.
type NetworkView struct {
	Interfaces  []string          `json:"interfaces,omitempty"`
	Listeners   []collect.Conn    `json:"listeners"`
	Connections []collect.Conn    `json:"connections"`
	DNSCache    []collect.DNSRec  `json:"dns_cache,omitempty"`
	DNSServers  []string          `json:"dns_servers,omitempty"`
	ARP         []collect.ARPRec  `json:"arp,omitempty"`
	Hosts       []string          `json:"hosts_file,omitempty"`
	Shares      []string          `json:"shares,omitempty"`
	Proxy       string            `json:"proxy,omitempty"`
	RDP         map[string]string `json:"rdp,omitempty"`
	Firewall    string            `json:"firewall_rules,omitempty"`
	Extra       map[string]any    `json:"extra,omitempty"`
}

// EventView is the digested log evidence; raw records live in the JSONL files.
type EventView struct {
	Sources []collect.ChanStat `json:"sources"`
	Kinds   map[string]int     `json:"kinds,omitempty"`
	IPs     []collect.IPStat   `json:"ip_stats,omitempty"`
	Alerts  []collect.Event    `json:"alerts"`
	Recent  []collect.Event    `json:"significant"`
}

// limits is one truncation tier: how many items of each list survive.
type limits struct {
	findings, ips, internal, entities, timeline  int
	processes, others, conns, listeners, dns     int
	arp, hosts, persistence, traces, files       int
	alerts, recent, ipstats, accounts, histories int
	webshells, webips, webreqs, skipped          int
}

// tiers go from generous to terse. High/critical findings are never dropped,
// so a host that is clearly compromised still reads clearly at the last tier.
var tiers = []limits{
	{findings: 150, ips: 30, internal: 20, entities: 60, timeline: 250,
		processes: 60, others: 150, conns: 120, listeners: 150, dns: 150, arp: 100, hosts: 150,
		persistence: 220, traces: 150, files: 150, alerts: 120, recent: 120, ipstats: 60,
		accounts: 60, histories: 20, webshells: 40, webips: 40, webreqs: 80, skipped: 80},
	{findings: 100, ips: 20, internal: 12, entities: 40, timeline: 150,
		processes: 40, others: 100, conns: 80, listeners: 100, dns: 100, arp: 60, hosts: 100,
		persistence: 140, traces: 100, files: 100, alerts: 80, recent: 80, ipstats: 40,
		accounts: 40, histories: 12, webshells: 25, webips: 25, webreqs: 50, skipped: 60},
	{findings: 60, ips: 12, internal: 8, entities: 25, timeline: 90,
		processes: 25, others: 60, conns: 50, listeners: 60, dns: 60, arp: 40, hosts: 60,
		persistence: 80, traces: 60, files: 60, alerts: 50, recent: 50, ipstats: 25,
		accounts: 25, histories: 8, webshells: 15, webips: 15, webreqs: 30, skipped: 40},
	{findings: 36, ips: 8, internal: 5, entities: 15, timeline: 50,
		processes: 15, others: 30, conns: 25, listeners: 30, dns: 30, arp: 20, hosts: 30,
		persistence: 40, traces: 30, files: 30, alerts: 30, recent: 30, ipstats: 15,
		accounts: 15, histories: 5, webshells: 10, webips: 10, webreqs: 20, skipped: 25},
}

func clip[T any](s []T, n int) []T {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func data[T any](r *collect.Result) (*T, bool) {
	if r == nil {
		return nil, false
	}
	v, ok := r.Data.(*T)
	return v, ok
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// Build assembles a summary at one truncation tier.
func Build(out *collect.Output, an *analy.Result, l limits) *Summary {
	mods := map[string]*collect.Result{}
	for _, r := range out.Results {
		mods[r.Module] = r
	}
	get := func(name string) *collect.Result { return mods[name] }

	s := &Summary{Meta: out.Meta, Risk: an.Risk, Skipped: clip(out.Skipped, l.skipped)}
	s.Findings = topFindings(an.Findings, l.findings)
	s.AttackerIPs = clip(an.AttackerIPs, l.ips)
	s.InternalIPs = clip(an.InternalIPs, l.internal)
	s.Entities = clip(an.Entities, l.entities)
	s.Timeline = clip(an.Timeline, l.timeline)

	procName := map[int]string{}
	if pr, ok := data[collect.Processes](get("processes")); ok {
		byID := make(map[int]*collect.Process, len(pr.Items))
		for i := range pr.Items {
			byID[pr.Items[i].PID] = &pr.Items[i]
			procName[pr.Items[i].PID] = pr.Items[i].Name
		}
		type scored struct {
			sc int
			p  collect.Process
		}
		var flagged []scored
		names := map[string]int{}
		serviceMapOK := false
		for i := range pr.Items {
			p := pr.Items[i]
			if p.Service != "" {
				serviceMapOK = true
			}
			if len(p.Flags) > 0 || byID[p.PPID] != nil {
				_, sc, _ := analy.ScoreProcess(&p, byID[p.PPID], serviceMapOK)
				if sc >= analy.MinProcessScore {
					flagged = append(flagged, scored{sc, p})
				} else {
					names[p.Name]++
				}
			} else {
				names[p.Name]++
			}
		}
		sort.SliceStable(flagged, func(i, j int) bool { return flagged[i].sc > flagged[j].sc })
		s.Processes = ProcessView{Count: pr.Count, Hidden: clip(pr.Hidden, 20), Flagged: []collect.Process{}, Others: []string{}}
		for _, f := range clip(flagged, l.processes) {
			s.Processes.Flagged = append(s.Processes.Flagged, f.p)
		}
		type nameCount struct {
			name string
			n    int
		}
		var ncs []nameCount
		for n, c := range names {
			ncs = append(ncs, nameCount{n, c})
		}
		sort.Slice(ncs, func(i, j int) bool {
			return ncs[i].n > ncs[j].n || (ncs[i].n == ncs[j].n && ncs[i].name < ncs[j].name)
		})
		for _, nc := range clip(ncs, l.others) {
			if nc.n > 1 {
				s.Processes.Others = append(s.Processes.Others, nc.name+" ×"+itoa(nc.n))
			} else {
				s.Processes.Others = append(s.Processes.Others, nc.name)
			}
		}
	}
	if n, ok := data[collect.Network](get("network")); ok {
		nv := &NetworkView{Interfaces: clip(n.Interfaces, 16), DNSServers: clip(n.DNSServers, 8), Hosts: clip(n.Hosts, l.hosts),
			Shares: n.Shares, Proxy: n.Proxy, RDP: n.RDP, Firewall: collect.Clip(n.Firewall, 6000), Extra: n.Extra}
		for _, c := range n.Listeners {
			c.Proc = procName[c.PID]
			nv.Listeners = append(nv.Listeners, c)
		}
		for _, c := range n.Connections {
			c.Proc = procName[c.PID]
			nv.Connections = append(nv.Connections, c)
		}
		sort.SliceStable(nv.Connections, func(i, j int) bool {
			ei, ej := collect.IsExternalIPStr(host(nv.Connections[i].Remote)), collect.IsExternalIPStr(host(nv.Connections[j].Remote))
			if ei != ej {
				return ei
			}
			return nv.Connections[i].PID < nv.Connections[j].PID
		})
		nv.Listeners, nv.Connections = clip(nv.Listeners, l.listeners), clip(nv.Connections, l.conns)
		sort.SliceStable(n.DNSCache, func(i, j int) bool { return n.DNSCache[i].Name < n.DNSCache[j].Name })
		nv.DNSCache, nv.ARP = clip(n.DNSCache, l.dns), clip(n.ARP, l.arp)
		s.Network = nv
	}
	if v, ok := data[collect.Sessions](get("sessions")); ok {
		s.Sessions = clip(v.Items, 40)
	}
	if v, ok := data[collect.Accounts](get("accounts")); ok {
		s.Accounts = clip(v.Items, l.accounts)
	}
	if v, ok := data[collect.Persistence](get("persistence")); ok {
		flagged := map[string]bool{}
		for _, e := range an.Entities {
			if e.Type == "persistence" {
				flagged[e.Ref] = true
			}
		}
		var first, rest []collect.Persist
		for _, it := range v.Items {
			if flagged[it.Location] || len(it.Flags) > 0 {
				first = append(first, it)
			} else {
				rest = append(rest, it)
			}
		}
		s.Persistence = append(clip(first, l.persistence), clip(rest, maxInt(0, l.persistence-len(first)))...)
	}
	if v, ok := data[collect.ExecTraces](get("exec_traces")); ok {
		var notable, recent []collect.ExecTrace
		for _, t := range v.Items {
			if collect.WritableWinPath(t.Path) || collect.TempWinPath(t.Path) {
				notable = append(notable, t)
			} else if inWindow(out.Meta, t.Last, t.First) {
				recent = append(recent, t)
			}
		}
		s.ExecTraces = append(clip(notable, l.traces), clip(recent, maxInt(0, l.traces-len(notable)))...)
	}
	if v, ok := data[collect.Files](get("files")); ok {
		items := append([]collect.FileItem{}, v.Items...)
		sort.SliceStable(items, func(i, j int) bool { return items[i].Score > items[j].Score })
		s.Files = clip(items, l.files)
	}
	if v, ok := data[collect.EventSummary](get("events")); ok {
		alerts := append([]collect.Event{}, v.Alerts...)
		sort.SliceStable(alerts, func(i, j int) bool {
			return alerts[i].Sev.Rank() > alerts[j].Sev.Rank() || (alerts[i].Sev == alerts[j].Sev && alerts[i].T.After(alerts[j].T))
		})
		ips := append([]collect.IPStat{}, v.IPs...)
		sort.SliceStable(ips, func(i, j int) bool { return ips[i].Fail+ips[i].OK*10 > ips[j].Fail+ips[j].OK*10 })
		s.Events = &EventView{Sources: v.Sources, Kinds: v.Kinds, IPs: clip(ips, l.ipstats), Alerts: clip(alerts, l.alerts), Recent: clip(v.Timeline, l.recent)}
	}
	if v, ok := data[collect.WebResult](get("web")); ok {
		w := *v
		w.IPs, w.Requests, w.Webshells = clip(v.IPs, l.webips), clip(v.Requests, l.webreqs), clip(v.Webshells, l.webshells)
		s.Web = &w
	}
	if v, ok := data[collect.Histories](get("history")); ok {
		s.History = clip(v.Items, l.histories)
	}
	if v, ok := data[collect.KernelInfo](get("kernel")); ok {
		s.Kernel = v
	}
	if v, ok := data[collect.IOCMatches](get("ioc")); ok {
		s.IOC = clip(v.Items, 200)
	}
	if sys := get("system"); sys != nil { // absent when every collector failed
		if v, ok := sys.Data.(map[string]any); ok {
			s.System = v
		}
	}
	return s
}

func itoa(n int) string { return strconv.Itoa(n) }

func host(addr string) string {
	if i := strings.LastIndexByte(addr, ':'); i >= 0 {
		return strings.Trim(addr[:i], "[]")
	}
	return addr
}

// inWindow reports whether any of the timestamps falls inside the analysis window.
func inWindow(meta *collect.Meta, ts ...*time.Time) bool {
	if meta == nil || meta.WindowStart == nil {
		return len(ts) > 0
	}
	for _, t := range ts {
		if t != nil && !t.Before(*meta.WindowStart) {
			return true
		}
	}
	return false
}

// topFindings keeps the most severe findings; high and critical always survive.
func topFindings(in []collect.Finding, n int) []collect.Finding {
	if len(in) <= n {
		return in
	}
	keep := make([]collect.Finding, 0, n)
	var rest []collect.Finding
	for _, f := range in {
		if f.Severity.Rank() >= collect.SevHigh.Rank() {
			keep = append(keep, f)
		} else {
			rest = append(rest, f)
		}
	}
	for _, f := range rest {
		if len(keep) >= n {
			break
		}
		keep = append(keep, f)
	}
	return keep
}

// Marshal compact JSON without HTML escaping.
func Marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// EstTokens estimates how many tokens a UTF-8 document costs: roughly 3.5
// ASCII characters or 1.1 CJK characters per token, whichever is larger.
func EstTokens(b []byte) int {
	ascii, wide := 0, 0
	for _, c := range b {
		switch {
		case c < 0x80:
			ascii++
		case c&0xC0 != 0x80:
			wide++
		}
	}
	return ascii*2/7 + wide*10/11
}

// TierCount reports how many truncation tiers exist (for tests and logging).
func TierCount() int { return len(tiers) }

// Fit builds the richest summary that fits maxTokens. It returns the JSON, the
// tier used and the estimated token count. If even the tersest tier is over
// budget, context-only sections are dropped so conclusions always make it in.
func Fit(out *collect.Output, an *analy.Result, maxTokens int) (b []byte, tier, tokens int) {
	for i, l := range tiers {
		s := Build(out, an, l)
		b, _ = Marshal(s)
		tier, tokens = i, EstTokens(b)
		if tokens <= maxTokens {
			return b, tier, tokens
		}
	}
	s := Build(out, an, tiers[len(tiers)-1])
	s.Processes.Others = nil
	if s.Events != nil {
		s.Events.Recent = nil
	}
	s.ExecTraces = nil
	s.Files = nil
	s.History = nil
	s.Accounts = nil
	if s.Network != nil {
		s.Network.DNSCache, s.Network.ARP = nil, nil
	}
	s.Persistence = clip(s.Persistence, 30)
	b, _ = Marshal(s)
	return b, len(tiers), EstTokens(b)
}

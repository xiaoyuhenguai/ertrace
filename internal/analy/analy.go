// Package analy is the offline rule engine. It turns collected inventories
// into scored attacker profiles, malicious entities, a timeline and a risk
// verdict. Everything here is pure computation over collect.Output, so it can
// be unit-tested on any platform.
package analy

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"ertrace/internal/collect"
)

// Risk is the rule engine's overall verdict.
type Risk struct {
	Level       collect.Severity   `json:"level"`
	Score       int                `json:"score"`
	Confidence  collect.Confidence `json:"confidence"`
	Summary     string             `json:"summary"`
	Compromised bool               `json:"likely_compromised"`
	Sources     []string           `json:"evidence_modules,omitempty"`
}

// IPProfile is one source address with everything observed about it.
type IPProfile struct {
	IP         string             `json:"ip"`
	Score      int                `json:"score"`
	Severity   collect.Severity   `json:"severity"`
	Confidence collect.Confidence `json:"confidence"`
	Roles      []string           `json:"roles,omitempty"`
	First      time.Time          `json:"first"`
	Last       time.Time          `json:"last"`
	Fail       int                `json:"fail"`
	OK         int                `json:"ok"`
	Kinds      map[string]int     `json:"evidence_counts,omitempty"`
	Users      []string           `json:"targeted_accounts,omitempty"`
	Evidence   []string           `json:"evidence,omitempty"`
	Private    bool               `json:"internal,omitempty"`
	Geo        map[string]string  `json:"geo,omitempty"`
}

// Entity is a process, file, autostart entry or account the engine flags.
type Entity struct {
	Type       string             `json:"type"`
	Name       string             `json:"name"`
	Score      int                `json:"score"`
	Severity   collect.Severity   `json:"severity"`
	Confidence collect.Confidence `json:"confidence"`
	Reasons    []string           `json:"reasons"`
	Ref        string             `json:"ref,omitempty"`
	Detail     string             `json:"detail,omitempty"`
	IPs        []string           `json:"ips,omitempty"`
	Time       *time.Time         `json:"time,omitempty"`
	Module     string             `json:"module"`
}

// Item is one line of the reconstructed timeline.
type Item struct {
	T    time.Time        `json:"t"`
	Kind string           `json:"kind"`
	Sev  collect.Severity `json:"sev"`
	Src  string           `json:"src,omitempty"`
	IP   string           `json:"ip,omitempty"`
	User string           `json:"user,omitempty"`
	Msg  string           `json:"msg"`
}

// Result is the engine's output for one collection.
type Result struct {
	Risk        Risk              `json:"risk"`
	AttackerIPs []IPProfile       `json:"attacker_ips"`
	InternalIPs []IPProfile       `json:"internal_ips,omitempty"`
	Entities    []Entity          `json:"suspicious_entities"`
	Findings    []collect.Finding `json:"findings"`
	Timeline    []Item            `json:"timeline"`
	EventKinds  map[string]int    `json:"event_kinds,omitempty"`
	// Ignored lists objects suppressed by the user's ignore list, so a reader
	// can see what was filtered and why instead of silently losing it.
	Ignored []string `json:"ignored,omitempty"`
}

type analyzer struct {
	out         *collect.Output
	modules     map[string]*collect.Result
	procByID    map[int]*collect.Process
	procScore   map[int]int
	entities    []Entity
	timeline    []Item
	findings    []collect.Finding
	window      time.Time
	ips         []IPProfile
	internal    []IPProfile
	ignoredHits []string
}

// Run scores a finished collection.
func Run(out *collect.Output) *Result {
	a := &analyzer{out: out, modules: map[string]*collect.Result{}, procByID: map[int]*collect.Process{}, procScore: map[int]int{}}
	if out.Meta != nil && out.Meta.WindowStart != nil {
		a.window = *out.Meta.WindowStart
	}
	for _, r := range out.Results {
		a.modules[r.Module] = r
	}
	a.findings = append(a.findings, out.Findings...)
	a.runProcesses()
	a.runPersistence()
	a.runFiles()
	a.runAccounts()
	a.ips, a.internal = a.runIPs()
	a.runTimeline()
	a.timeline = capTimeline(a.timeline, 400)
	sort.SliceStable(a.entities, func(i, j int) bool { return a.entities[i].Score > a.entities[j].Score })
	sort.SliceStable(a.findings, func(i, j int) bool {
		si := a.findings[i].Severity.Rank()*1000 + a.findings[i].Score
		sj := a.findings[j].Severity.Rank()*1000 + a.findings[j].Score
		return si > sj
	})
	return &Result{
		Risk: a.risk(), AttackerIPs: a.ips, InternalIPs: a.internal, Entities: a.entities,
		Findings: a.findings, Timeline: a.timeline,
		EventKinds: a.eventKinds(), Ignored: a.ignoredHits,
	}
}

// isTrustedSigned reports a signature that verified against a trusted chain.
// Signed software can still be hostile, so callers apply only a small discount
// and only to weak, score-driven flags.
func isTrustedSigned(status string) bool {
	return status == collect.SigOK || status == collect.SigCatalog
}

// ignored reports whether any -ignore pattern matches one of the object's
// fields. A hit is recorded so the reader can see what the list filtered.
func (a *analyzer) ignored(typ string, fields ...string) bool {
	for _, pat := range a.out.Ignore {
		p := strings.TrimSpace(pat)
		if p == "" || strings.HasPrefix(p, "#") {
			continue
		}
		for _, f := range fields {
			if f == "" {
				continue
			}
			if ignoreMatch(p, f) {
				hit := fmt.Sprintf("%s: %s (忽略规则 %q)", typ, fields[0], p)
				a.ignoredHits = collect.AppendBounded(a.ignoredHits, hit, 60)
				return true
			}
		}
	}
	return false
}

// ignoreMatch applies one -ignore pattern. A pattern containing * or ? is a
// full-string glob (* spans path separators); anything else is a
// case-insensitive substring. Both sides use forward slashes.
func ignoreMatch(pattern, s string) bool {
	norm := func(v string) string {
		return strings.ToLower(strings.ReplaceAll(v, `\`, "/"))
	}
	p, v := norm(strings.TrimSpace(pattern)), norm(s)
	if strings.ContainsAny(p, "*?") {
		var b strings.Builder
		b.WriteString("^")
		for _, r := range p {
			switch r {
			case '*':
				b.WriteString(".*")
			case '?':
				b.WriteString(".")
			default:
				b.WriteString(regexp.QuoteMeta(string(r)))
			}
		}
		b.WriteString("$")
		return regexp.MustCompile(b.String()).MatchString(v)
	}
	return strings.Contains(v, p)
}

func typed[T any](a *analyzer, module string) *T {
	r := a.modules[module]
	if r == nil {
		return nil
	}
	if v, ok := r.Data.(*T); ok {
		return v
	}
	return nil
}

func (a *analyzer) eventKinds() map[string]int {
	if es := typed[collect.EventSummary](a, "events"); es != nil {
		return es.Kinds
	}
	return nil
}

func inWindow(a *analyzer, t time.Time) bool {
	return a.window.IsZero() || !t.Before(a.window)
}

func severityOf(score int) collect.Severity {
	switch {
	case score >= 70:
		return collect.SevCritical
	case score >= 45:
		return collect.SevHigh
	case score >= 25:
		return collect.SevMedium
	case score >= 10:
		return collect.SevLow
	}
	return collect.SevInfo
}

// scored fills in the severity and a default confidence so the entity and the
// finding derived from it carry the same values.
func scored(e Entity) Entity {
	e.Severity = severityOf(e.Score)
	if e.Confidence == "" {
		e.Confidence = collect.ConfLow
	}
	return e
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func fmtTime(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.Format("2006-01-02 15:04:05")
}

func firstTime(ts ...*time.Time) *time.Time {
	for _, t := range ts {
		if t != nil && !t.IsZero() {
			return t
		}
	}
	return nil
}

func entityTypeName(t string) string {
	switch t {
	case "process":
		return "进程"
	case "file":
		return "文件"
	case "persistence":
		return "自启动项"
	case "account":
		return "账号"
	case "webshell":
		return "Webshell"
	}
	return t
}

func entityFinding(e Entity, cat string) collect.Finding {
	return collect.Finding{
		Module: e.Module, Category: cat, Title: "可疑" + entityTypeName(e.Type) + ": " + e.Name,
		Detail: strings.Join(e.Reasons, "; "), Severity: e.Severity, Confidence: e.Confidence, Score: e.Score,
		Subjects: []string{e.Ref}, Evidence: collect.Clip(e.Detail, 400), IPs: e.IPs, Time: e.Time,
	}
}

// ---------------------------------------------------------------------------
// Processes

// shellTools are interpreters malware abuses to run its code.
var shellTools = map[string]bool{
	"cmd.exe": true, "powershell.exe": true, "pwsh.exe": true, "wscript.exe": true, "cscript.exe": true,
	"mshta.exe": true, "rundll32.exe": true, "regsvr32.exe": true, "certutil.exe": true, "bitsadmin.exe": true,
}

// spawnSuspectParents: an interpreter started by one of these suggests document
// or web exploitation. Explorer alone is weak, since users open cmd themselves.
var spawnSuspectParents = map[string]int{
	"chrome.exe": 45, "msedge.exe": 45, "firefox.exe": 45, "iexplore.exe": 45, "brave.exe": 45, "opera.exe": 45,
	"qqbrowser.exe": 45, "360se.exe": 45, "360chrome.exe": 45, "sogouexplorer.exe": 45, "ucbrowser.exe": 45,
	"winword.exe": 55, "excel.exe": 55, "powerpnt.exe": 55, "outlook.exe": 50, "acrord32.exe": 45, "acrobat.exe": 45,
	"wps.exe": 45, "et.exe": 45, "wpp.exe": 45,
	"w3wp.exe": 60, "httpd.exe": 60, "nginx.exe": 55, "sqlservr.exe": 55, "mysqld.exe": 50, "php.exe": 50,
	"php-cgi.exe": 60, "java.exe": 30, "javaw.exe": 30, "tomcat8.exe": 50, "tomcat9.exe": 50, "tomcat10.exe": 50,
	"wmiprvse.exe": 30, "dllhost.exe": 35, "runtimebroker.exe": 35, "searchprotocolhost.exe": 45, "searchfilterhost.exe": 45,
	"explorer.exe": 8, "svchost.exe": 15,
}

// criticalParents must never own children beyond the listed ones. A child is
// only reported when it is an interpreter or lives outside the Windows system
// directories: the exceptions name the children Windows is known to start, and
// anything else run from System32 is a platform component.
var criticalParents = []struct {
	parent string
	except []string
}{
	{"lsass.exe", nil},
	{"wininit.exe", []string{"lsass.exe", "services.exe", "winlogon.exe", "lsaiso.exe", "fontdrvhost.exe"}},
	{"smss.exe", []string{"csrss.exe", "wininit.exe"}},
	{"csrss.exe", []string{"conhost.exe", "winlogon.exe"}},
}

// serviceHostChildren are started by services.exe without being services
// themselves: the user-mode driver framework hosts, launched on demand by the
// WUDFSvc service for UMDF drivers.
var serviceHostChildren = map[string]bool{"wudfhost.exe": true, "wudfcompanionhost.exe": true}

// MinProcessScore is the lowest score at which a process is worth listing for
// a reader. Below it only weak traits apply (a user-writable directory or a
// missing signature on their own), which describes most desktop applications.
const MinProcessScore = 20

func inWindowsDir(exe string) bool {
	s := strings.ToLower(exe)
	return strings.Contains(s, `\windows\system32\`) || strings.Contains(s, `\windows\syswow64\`)
}

// ScoreProcess is the heart of process triage. It is pure and unit-tested.
// serviceMapOK is false when the service inventory could not be read, in which
// case "not registered as a service" would be true for every process.
func ScoreProcess(p *collect.Process, parent *collect.Process, serviceMapOK bool) (reasons []string, score int, conf collect.Confidence) {
	conf = collect.ConfLow
	for _, f := range p.Flags {
		if pf, ok := collect.ProcFlags[f]; ok {
			reasons = append(reasons, pf.Text)
			score += pf.W
			if pf.Conf.Rank() > conf.Rank() {
				conf = pf.Conf
			}
		}
	}
	name := strings.ToLower(p.Name)
	if parent != nil {
		pn := strings.ToLower(parent.Name)
		if shellTools[name] {
			if w, ok := spawnSuspectParents[pn]; ok {
				reasons = append(reasons, fmt.Sprintf("由 %s 启动了解释器 %s", parent.Name, p.Name))
				score += w
				if w >= 30 && conf != collect.ConfHigh {
					conf = collect.ConfMedium
				}
			}
		}
		for _, rule := range criticalParents {
			if pn != rule.parent || contains(rule.except, name) {
				continue
			}
			if p.Exe != "" && inWindowsDir(p.Exe) && !shellTools[name] {
				continue
			}
			reasons = append(reasons, fmt.Sprintf("不应有子进程的 %s 启动了 %s", parent.Name, p.Name))
			score += 40
			if conf != collect.ConfHigh {
				conf = collect.ConfMedium
			}
		}
		if pn == "services.exe" && serviceMapOK && p.Service == "" && !serviceHostChildren[name] {
			reasons = append(reasons, "父进程为 services.exe 但未注册为服务")
			score += 40
			if conf != collect.ConfHigh {
				conf = collect.ConfMedium
			}
		}
	}
	return reasons, score, conf
}

func hostOf(addr string) string {
	if i := strings.LastIndexByte(addr, ':'); i >= 0 {
		return strings.Trim(addr[:i], "[]")
	}
	return addr
}

func (a *analyzer) runProcesses() {
	pr := typed[collect.Processes](a, "processes")
	if pr == nil {
		return
	}
	for i := range pr.Items {
		a.procByID[pr.Items[i].PID] = &pr.Items[i]
	}
	serviceMapOK := false
	for i := range pr.Items {
		if pr.Items[i].Service != "" {
			serviceMapOK = true
			break
		}
	}
	connIPs := map[int][]string{}
	if n := typed[collect.Network](a, "network"); n != nil {
		for _, c := range n.Connections {
			if host := hostOf(c.Remote); collect.IsExternalIPStr(host) {
				connIPs[c.PID] = collect.AppendBounded(connIPs[c.PID], host, 10)
			}
		}
	}
	for i := range pr.Items {
		p := &pr.Items[i]
		reasons, score, conf := ScoreProcess(p, a.procByID[p.PPID], serviceMapOK)
		if len(reasons) > 0 && p.PPID > 0 && a.procByID[p.PPID] == nil {
			reasons = append(reasons, "父进程已退出")
		}
		if isTrustedSigned(p.Signed) && score > 0 && score < 45 {
			// A valid signature is evidence of provenance; keep it from
			// pushing weak flags (user-writable dir, missing service) over
			// the reporting line on their own.
			score -= 15
			if score < 0 {
				score = 0
			}
			reasons = append(reasons, "镜像有可信数字签名(评分下调)")
		}
		a.procScore[p.PID] = score
		if score < 25 {
			continue
		}
		if a.ignored("进程", p.Exe, p.Name) {
			continue
		}
		e := Entity{Type: "process", Name: p.Name, Score: score, Confidence: conf, Reasons: reasons, Module: "processes",
			Ref:    fmt.Sprintf("pid:%d", p.PID),
			Detail: collect.Clip(collect.TrimSpaceJoin("exe="+p.Exe, "cmd="+p.Cmdline, "user="+p.User, "parent="+p.Parent, "sig="+p.Signed+" "+p.Signer), 600),
			IPs:    connIPs[p.PID],
			Time:   p.Start,
		}
		e = scored(e)
		a.entities = append(a.entities, e)
		a.findings = append(a.findings, entityFinding(e, collect.CatExecution))
		if score >= 45 && p.Start != nil {
			a.timeline = append(a.timeline, Item{T: *p.Start, Kind: "process", Sev: e.Severity, Src: "processes",
				Msg: fmt.Sprintf("可疑进程启动 %s (pid %d): %s", p.Name, p.PID, strings.Join(reasons, "; "))})
		}
	}
	for _, h := range pr.Hidden {
		a.findings = append(a.findings, collect.Finding{
			Module: "processes", Category: collect.CatDefenseEvasion, Title: "隐藏进程",
			Detail:   fmt.Sprintf("PID %d (%s) 可被打开但不出现在进程枚举结果中", h.PID, h.Name),
			Severity: collect.SevCritical, Confidence: collect.ConfHigh, Score: 100,
			Subjects: []string{fmt.Sprintf("pid:%d", h.PID)}, Evidence: h.Note,
		})
	}
}

// ---------------------------------------------------------------------------
// Persistence

func (a *analyzer) runPersistence() {
	ps := typed[collect.Persistence](a, "persistence")
	if ps == nil {
		return
	}
	accts := typed[collect.Accounts](a, "accounts")
	acctByName := map[string]*collect.Account{}
	if accts != nil {
		for i := range accts.Items {
			acctByName[strings.ToLower(accts.Items[i].Name)] = &accts.Items[i]
		}
	}
	for i := range ps.Items {
		it := &ps.Items[i]
		score, reasons := 0, []string{}
		for _, f := range it.Flags {
			if pf, ok := collect.PersistFlags[f]; ok {
				reasons = append(reasons, pf.Text)
				score += pf.W
			}
		}
		if it.Kind == "hidden_account" {
			// Hiding a privileged local account is a backdoor; a non-privileged
			// hidden entry (sandbox/helper accounts use the same key) stays weak.
			if ac := acctByName[strings.ToLower(it.Name)]; ac != nil && ac.Admin {
				if pf, ok := collect.PersistFlags["hijack"]; ok {
					reasons = append(reasons, "隐藏的管理员账号")
					score += pf.W
				}
			}
		}
		if score < 25 {
			continue
		}
		if isTrustedSigned(it.Signed) && score > 0 && score < 45 {
			score -= 15
			reasons = append(reasons, "自启动项有可信数字签名(评分下调)")
		}
		if score < 25 {
			continue
		}
		if a.ignored("自启动项", it.Target, it.Name, it.Command, it.Location) {
			continue
		}
		conf := collect.ConfMedium
		if score >= 45 {
			conf = collect.ConfHigh
		}
		e := Entity{Type: "persistence", Name: it.Kind + " " + it.Name, Score: score, Confidence: conf, Reasons: reasons,
			Module: "persistence", Ref: it.Location,
			Detail: collect.Clip(collect.TrimSpaceJoin("command="+it.Command, "target="+it.Target, "user="+it.User, "state="+it.State, "sig="+it.Signed), 500),
			Time:   firstTime(it.KeyTime, it.Mtime)}
		if it.Location != "" && nameDuplicated(ps.Items, it.Kind+" "+it.Name) {
			// Two cron files carrying the same user (or two shell rc files with
			// the same base name) would look identical in the report; the
			// location is what tells them apart.
			e.Name += " (" + it.Location + ")"
		}
		e = scored(e)
		a.entities = append(a.entities, e)
		a.findings = append(a.findings, entityFinding(e, collect.CatPersistence))
		if t := firstTime(it.KeyTime, it.Mtime); t != nil {
			a.timeline = append(a.timeline, Item{T: *t, Kind: "persistence", Sev: e.Severity, Src: "persistence",
				Msg: fmt.Sprintf("自启动项 %s (%s)", it.Name, it.Kind)})
		}
	}
}

// nameDuplicated reports whether more than one persistence entry carries the
// same kind+name, so the entity name needs the location to be unambiguous.
func nameDuplicated(items []collect.Persist, name string) bool {
	n := 0
	for _, it := range items {
		if it.Kind+" "+it.Name == name {
			n++
		}
	}
	return n > 1
}

// ---------------------------------------------------------------------------
// Files and webshells

func (a *analyzer) runFiles() {
	f := typed[collect.Files](a, "files")
	if f == nil {
		return
	}
	for i := range f.Items {
		it := &f.Items[i]
		score, reasons := 0, []string{}
		strong := false
		for _, r := range it.Reasons {
			if fr, ok := collect.FileReasons[r]; ok {
				reasons = append(reasons, fr.Text)
				score += fr.W
				strong = strong || fr.W >= 35
			} else {
				reasons = append(reasons, r)
			}
		}
		if isTrustedSigned(it.Signed) && score > 0 && score < 45 {
			score -= 15
			if score < 0 {
				score = 0
			}
			reasons = append(reasons, "文件有可信数字签名(评分下调)")
		}
		if score < 25 {
			continue
		}
		if a.ignored("文件", it.Path) {
			continue
		}
		conf := collect.ConfLow
		if strong {
			conf = collect.ConfMedium
		}
		e := Entity{Type: "file", Name: it.Path, Score: score, Confidence: conf, Reasons: reasons, Module: "files",
			Ref: it.Path,
			Detail: collect.Clip(fmt.Sprintf("size=%d mtime=%s ctime=%s sha256=%s sig=%s %s",
				it.Size, fmtTime(it.Mtime), fmtTime(it.Ctime), it.Hash, it.Signed, it.Signer), 500),
			Time: firstTime(it.Ctime, it.Mtime)}
		e = scored(e)
		a.entities = append(a.entities, e)
		a.findings = append(a.findings, entityFinding(e, collect.CatExecution))
		if t := firstTime(it.Ctime, it.Mtime); t != nil && score >= 45 {
			a.timeline = append(a.timeline, Item{T: *t, Kind: "file", Sev: e.Severity, Src: "files",
				Msg: "可疑文件落地 " + it.Path + ": " + strings.Join(reasons, "; ")})
		}
	}
	w := typed[collect.WebResult](a, "web")
	if w == nil {
		return
	}
	for i := range w.Webshells {
		it := w.Webshells[i]
		if a.ignored("Webshell", it.Path) {
			continue
		}
		score := it.Score
		if score == 0 {
			score = 65
		}
		e := Entity{Type: "webshell", Name: it.Path, Score: score, Confidence: collect.ConfMedium, Module: "web",
			Reasons: append([]string{"内容命中 Webshell 特征"}, it.Reasons...), Ref: it.Path,
			Detail: collect.Clip(fmt.Sprintf("size=%d mtime=%s sha256=%s", it.Size, fmtTime(it.Mtime), it.Hash), 400),
			Time:   firstTime(it.Mtime, it.Ctime)}
		e = scored(e)
		a.entities = append(a.entities, e)
		a.findings = append(a.findings, entityFinding(e, collect.CatPersistence))
		if t := firstTime(it.Mtime, it.Ctime); t != nil {
			a.timeline = append(a.timeline, Item{T: *t, Kind: "webshell", Sev: e.Severity, Src: "web",
				Msg: "疑似 Webshell 落地 " + it.Path})
		}
	}
}

// ---------------------------------------------------------------------------
// Accounts

func (a *analyzer) runAccounts() {
	ac := typed[collect.Accounts](a, "accounts")
	if ac == nil {
		return
	}
	for i := range ac.Items {
		it := &ac.Items[i]
		score, reasons := 0, []string{}
		for _, f := range it.Flags {
			if af, ok := collect.AccountFlags[f]; ok {
				reasons = append(reasons, af.Text)
				score += af.W
			}
		}
		if score < 25 {
			continue
		}
		if a.ignored("账号", it.Name) {
			continue
		}
		e := Entity{Type: "account", Name: it.Name, Score: score, Confidence: collect.ConfMedium, Reasons: reasons, Module: "accounts",
			Ref:    it.SID,
			Detail: collect.Clip(fmt.Sprintf("home=%s shell=%s last_logon=%s pwd_changed=%s", it.Home, it.Shell, fmtTime(it.LastLogon), fmtTime(it.PwdChanged)), 300),
			Time:   firstTime(it.PwdChanged)}
		e = scored(e)
		a.entities = append(a.entities, e)
		a.findings = append(a.findings, entityFinding(e, collect.CatPrivEsc))
	}
}

// ---------------------------------------------------------------------------
// Timeline

func (a *analyzer) runTimeline() {
	es := typed[collect.EventSummary](a, "events")
	if es != nil {
		for _, ev := range es.Timeline {
			a.timeline = append(a.timeline, Item{T: ev.T, Kind: ev.Kind, Sev: ev.Sev, Src: ev.Src, IP: ev.IP, User: ev.User, Msg: ev.Msg})
		}
	}
	// Log records below medium severity (a failed password is Low, a success is
	// Info) never reach the event timeline, so the story of a brute force that
	// worked would have no line at all. The IP profiles know the first time an
	// address appeared and whether it got in; the event digest knows when the
	// last success happened. One line for the start of the campaign and one
	// for the success make the timeline read as an attack.
	type ipTime struct {
		first    time.Time
		last     time.Time
		lastOK   *time.Time
		users    []string
		fail, ok int
	}
	times := map[string]ipTime{}
	if es != nil {
		for _, st := range es.IPs {
			times[st.IP] = ipTime{first: st.First, last: st.Last, lastOK: st.LastOK, users: st.Users, fail: st.Fail, ok: st.OK}
		}
	}
	for _, ip := range a.ips {
		it := times[ip.IP]
		if it.first.IsZero() {
			it.first, it.last = ip.First, ip.Last
		}
		if it.fail == 0 && it.ok == 0 {
			it.fail, it.ok, it.users = ip.Fail, ip.OK, ip.Users
		}
		roleHas := func(r string) bool { return contains(ip.Roles, r) }
		if roleHas("brute_force") || it.fail > 0 {
			sev := collect.SevMedium
			if roleHas("brute_force") {
				sev = collect.SevHigh
			}
			a.timeline = append(a.timeline, Item{T: it.first, Kind: "logon_fail", Sev: sev, Src: "events", IP: ip.IP, User: strings.Join(it.users, ","),
				Msg: fmt.Sprintf("登录尝试 %d 次、失败 %d 次（账号 %s）", it.fail+it.ok, it.fail, strings.Join(it.users, ","))})
		}
		if it.ok > 0 || roleHas("entry") || roleHas("webshell") || roleHas("web_attack") {
			sev := collect.SevHigh
			when := it.last
			msg := "来自 " + ip.IP + " 的登录成功"
			switch {
			case roleHas("webshell"):
				sev, msg = collect.SevCritical, "来自 "+ip.IP+" 的 Webshell 访问"
			case roleHas("web_attack"):
				msg = "来自 " + ip.IP + " 的 Web 攻击请求"
			case it.ok > 0:
				if roleHas("brute_force") {
					sev = collect.SevCritical
				}
				if it.lastOK != nil {
					when = *it.lastOK
				}
			}
			a.timeline = append(a.timeline, Item{T: when, Kind: "attacker_activity", Sev: sev, Src: "analy", IP: ip.IP, Msg: msg})
		}
		if roleHas("c2") {
			// A connection outward to the attacker (or an address the attacker
			// controls) is the other half of the story: neither an event log
			// record nor an entity carries its time by itself.
			when := it.last
			if when.IsZero() {
				when = ip.Last
			}
			a.timeline = append(a.timeline, Item{T: when, Kind: "c2", Sev: collect.SevCritical, Src: "analy", IP: ip.IP,
				Msg: "可疑进程外连 " + ip.IP + "（" + strings.Join(ip.Evidence[:min(len(ip.Evidence), 2)], "；") + "）"})
		}
	}
	if ex := typed[collect.ExecTraces](a, "exec_traces"); ex != nil {
		for _, t := range ex.Items {
			lt := firstTime(t.Last, t.First)
			if lt == nil || !inWindow(a, *lt) || !(collect.WritableWinPath(t.Path) || collect.TempWinPath(t.Path)) {
				continue
			}
			a.timeline = append(a.timeline, Item{T: *lt, Kind: "exec", Sev: collect.SevInfo, Src: t.Source, User: t.User,
				Msg: fmt.Sprintf("程序执行 %s (运行 %d 次)", t.Path, t.Count)})
		}
	}
	sort.SliceStable(a.timeline, func(i, j int) bool { return a.timeline[i].T.Before(a.timeline[j].T) })
}

// capTimeline keeps the most severe and most recent lines when the timeline is too long.
func capTimeline(items []Item, max int) []Item {
	if len(items) <= max {
		return items
	}
	idx := make([]int, len(items))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(x, y int) bool {
		ix, iy := idx[x], idx[y]
		if items[ix].Sev.Rank() != items[iy].Sev.Rank() {
			return items[ix].Sev.Rank() > items[iy].Sev.Rank()
		}
		return items[ix].T.After(items[iy].T)
	})
	keep := map[int]bool{}
	for _, i := range idx[:max] {
		keep[i] = true
	}
	out := make([]Item, 0, max)
	for i, it := range items {
		if keep[i] {
			out = append(out, it)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// IP scoring

// ipKinds maps an observation kind to {weight per occurrence, most it may add}.
var ipKinds = map[string][2]float64{
	"logon_fail": {1, 40}, "logon_fail_invalid": {1, 40}, "ssh_preauth": {0.3, 10}, "ntlm_fail": {0.5, 15},
	"rdp_auth_ok": {25, 25}, "rdp_session": {15, 30}, "rdp_conn": {4, 12}, "share_access": {2, 15},
	"ssh_session": {15, 30},
	"web_attack":  {4, 40}, "webshell": {50, 100}, "proc_conn": {30, 90}, "conn": {1, 3}, "ioc": {100, 100},
	"alert": {5, 20}, "ban": {3, 15}, "sudo_ok": {1, 3}, "cron_remote": {0, 0},
	"logon_ok": {0, 0}, "logon_ok_priv": {0, 0}, "brute_success": {0, 0}, "web_scan": {0, 0},
}

// ipKindText names evidence kinds for people.
var ipKindText = map[string]string{
	"logon_fail": "登录失败", "logon_fail_invalid": "无效用户名尝试", "ssh_preauth": "认证前断开", "ntlm_fail": "NTLM 认证失败",
	"rdp_auth_ok": "RDP 认证成功", "rdp_session": "当前 RDP 会话", "rdp_conn": "RDP 连接", "share_access": "共享访问",
	"ssh_session": "当前 SSH 会话",
	"web_attack":  "Web 攻击请求", "webshell": "Webshell 访问", "web_scan": "目录扫描", "proc_conn": "可疑进程外连", "conn": "当前连接",
	"ioc": "命中威胁情报", "alert": "高危事件", "ban": "被 fail2ban 封禁", "sudo_ok": "sudo 提权",
	"logon_ok": "登录成功", "logon_ok_priv": "特权账号登录成功", "brute_success": "失败多次后登录成功",
}

type ipRec struct {
	score map[string]float64
	kinds map[string]int
	Fail  int
	OK    int
	users []string
	ev    []string
	first time.Time
	last  time.Time
}

func (r *ipRec) add(kind string, n int, t time.Time, user, ev string) {
	if n <= 0 {
		return
	}
	if r.score == nil {
		r.score, r.kinds = map[string]float64{}, map[string]int{}
	}
	limit, known := ipKinds[kind]
	if !known {
		limit = [2]float64{1, 5}
	}
	r.kinds[kind] += n
	add := float64(n) * limit[0]
	if cur := r.score[kind]; cur+add > limit[1] {
		add = limit[1] - cur
	}
	if add > 0 {
		r.score[kind] += add
	}
	if !t.IsZero() {
		if r.first.IsZero() || t.Before(r.first) {
			r.first = t
		}
		if t.After(r.last) {
			r.last = t
		}
	}
	r.users = collect.AppendBounded(r.users, user, 20)
	if ev != "" && len(r.ev) < 12 && !contains(r.ev, ev) {
		r.ev = append(r.ev, ev)
	}
}

func (r *ipRec) bump(kind string, w float64) {
	if r.score == nil {
		r.score, r.kinds = map[string]float64{}, map[string]int{}
	}
	if r.score[kind] < w {
		r.score[kind] = w
	}
	if r.kinds[kind] == 0 {
		r.kinds[kind] = 1
	}
}

func (r *ipRec) total() float64 {
	s := 0.0
	for _, v := range r.score {
		s += v
	}
	return s
}

func (a *analyzer) runIPs() (external, internal []IPProfile) {
	recs := map[string]*ipRec{}
	get := func(ip string) *ipRec {
		if recs[ip] == nil {
			recs[ip] = &ipRec{}
		}
		return recs[ip]
	}
	now := time.Now()

	if es := typed[collect.EventSummary](a, "events"); es != nil {
		for _, st := range es.IPs {
			r := get(st.IP)
			r.Fail, r.OK = st.Fail, st.OK
			for k, n := range st.Kinds {
				r.add(k, n, time.Time{}, "", "")
			}
			// The log collector knows when this address was first and last
			// seen; the evidence loop above must not stamp every kind with
			// the last timestamp (the profile would then say first == last).
			if !st.First.IsZero() && (r.first.IsZero() || st.First.Before(r.first)) {
				r.first = st.First
			}
			if st.Last.After(r.last) {
				r.last = st.Last
			}
			for _, u := range st.Users {
				r.users = collect.AppendBounded(r.users, u, 20)
			}
			for _, s := range st.Sample {
				if len(r.ev) < 12 && !contains(r.ev, s) {
					r.ev = append(r.ev, s)
				}
			}
			switch {
			case st.OK == 0:
			case st.Fail >= 20:
				r.bump("brute_success", 45) // hundreds of guesses, then one that worked
			case st.Fail >= 5:
				r.bump("brute_success", 15) // a mistyped password also looks like this
			default:
				r.bump("logon_ok", 4)
			}
		}
		for _, ev := range es.Alerts {
			if ev.IP != "" {
				get(ev.IP).add("alert", 1, ev.T, ev.User, ev.Src+": "+collect.Clip(ev.Msg, 120))
			}
		}
	}
	if s := typed[collect.Sessions](a, "sessions"); s != nil {
		for _, sess := range s.Items {
			if sess.ClientIP == "" || sess.Protocol != "rdp" && sess.Protocol != "ssh" {
				continue
			}
			r := get(sess.ClientIP)
			kind, label := "rdp_session", "RDP"
			if sess.Protocol == "ssh" {
				kind, label = "ssh_session", "SSH"
			}
			r.add(kind, 1, now, sess.User, "当前 "+label+" 会话 账号="+sess.User+" 客户端名="+sess.ClientName)
			if collect.IsAdminName(sess.User) {
				r.bump("logon_ok_priv", 20)
			}
		}
	}
	if n := typed[collect.Network](a, "network"); n != nil {
		seen := map[string]bool{}
		for _, c := range n.Connections {
			host := hostOf(c.Remote)
			if !collect.IsExternalIPStr(host) || c.State != "established" && c.State != "syn_sent" {
				continue
			}
			if a.procScore[c.PID] >= 25 {
				get(host).add("proc_conn", 1, now, "", fmt.Sprintf("可疑进程 pid=%d (%s) 连接 %s", c.PID, c.Proc, c.Remote))
			} else if !seen[host] {
				seen[host] = true
				get(host).add("conn", 1, now, "", "")
			}
		}
	}
	if w := typed[collect.WebResult](a, "web"); w != nil {
		for _, st := range w.IPs {
			r := get(st.IP)
			if st.ScanScore >= 10 {
				r.bump("web_scan", float64(min(st.ScanScore/10, 15)))
			}
			r.add("web_attack", st.Suspicious, st.Last, "", "Web 攻击请求 "+strings.Join(st.URIs, " ; "))
			r.add("webshell", st.ShellHits, st.Last, "", "Webshell 访问 "+strings.Join(st.URIs, " ; "))
		}
	}
	if m := typed[collect.IOCMatches](a, "ioc"); m != nil {
		for _, it := range m.Items {
			if it.Type == "ip" {
				get(it.Value).add("ioc", 1, now, "", "命中威胁情报: "+strings.Join(it.Where, "; "))
			}
		}
	}

	for ip, r := range recs {
		score := int(r.total() + 0.5)
		if score < 10 && r.OK == 0 {
			continue
		}
		if r.kinds["logon_ok_priv"] > 0 {
			r.bump("logon_ok_priv", 20)
			score = int(r.total() + 0.5)
		}
		if r.first.IsZero() {
			r.first, r.last = now, now
		}
		p := IPProfile{
			IP: ip, Score: score, Severity: severityOf(score), Fail: r.Fail, OK: r.OK,
			First: r.first, Last: r.last, Kinds: r.kinds, Users: r.users,
			Private: collect.IsPrivateIP(collect.ParseIP(ip)),
		}
		type kv struct {
			k string
			n int
			w float64
		}
		var kvs []kv
		for k, n := range r.kinds {
			if n > 0 {
				kvs = append(kvs, kv{k, n, r.score[k]})
			}
		}
		sort.SliceStable(kvs, func(i, j int) bool {
			return kvs[i].w > kvs[j].w || (kvs[i].w == kvs[j].w && kvs[i].n > kvs[j].n)
		})
		for _, e := range kvs {
			k, n := e.k, e.n
			txt := ipKindText[k]
			if txt == "" {
				txt = k
			}
			if cap := ipKinds[k][1]; cap > 0 && float64(n) > cap && ipKinds[k][0] > 0 {
				p.Evidence = append(p.Evidence, fmt.Sprintf("%s ×%d(计分已封顶)", txt, n))
			} else {
				p.Evidence = append(p.Evidence, fmt.Sprintf("%s ×%d", txt, n))
			}
		}
		p.Evidence = append(p.Evidence, r.ev...)
		p.Evidence = p.Evidence[:min(len(p.Evidence), 16)]
		switch {
		case r.Fail >= 20:
			p.Roles = append(p.Roles, "brute_force")
		case r.Fail > 0:
			p.Roles = append(p.Roles, "recon")
		}
		if r.OK > 0 || r.kinds["rdp_auth_ok"] > 0 || r.kinds["rdp_session"] > 0 || r.kinds["ssh_session"] > 0 || r.kinds["logon_ok"] > 0 {
			p.Roles = append(p.Roles, "entry")
		}
		if r.score["web_attack"] > 0 || r.score["web_scan"] > 0 {
			p.Roles = append(p.Roles, "web_attack")
		}
		if r.score["webshell"] > 0 {
			p.Roles = append(p.Roles, "webshell")
		}
		if r.score["proc_conn"] > 0 {
			p.Roles = append(p.Roles, "c2")
		}
		if p.Private && (r.OK > 0 || r.score["share_access"] >= 5) {
			p.Roles = append(p.Roles, "lateral")
		}
		strong := r.OK > 0 || r.score["webshell"] > 0 || r.score["proc_conn"] > 0 || r.score["ioc"] > 0 || r.kinds["rdp_session"] > 0 || r.kinds["ssh_session"] > 0
		switch {
		case strong && len(r.kinds) >= 3:
			p.Confidence = collect.ConfHigh
		case strong || r.Fail >= 50 || r.score["rdp_auth_ok"] > 0:
			p.Confidence = collect.ConfMedium
		default:
			p.Confidence = collect.ConfLow
		}
		if len(r.users) > 0 {
			p.Users = r.users[:min(len(r.users), 10)]
		}
		if p.Private {
			if score >= 15 {
				internal = append(internal, p)
			}
		} else {
			external = append(external, p)
		}
	}
	sort.SliceStable(external, func(i, j int) bool { return external[i].Score > external[j].Score })
	sort.SliceStable(internal, func(i, j int) bool { return internal[i].Score > internal[j].Score })
	return external[:min(len(external), 50)], internal[:min(len(internal), 30)]
}

// ---------------------------------------------------------------------------
// Risk verdict

func (a *analyzer) risk() Risk {
	var risk Risk
	risk.Level = collect.SevInfo
	critical, high, medium := 0, 0, 0
	strongModules, anyModules := map[string]bool{}, map[string]bool{}
	for _, e := range a.entities {
		if e.Severity.Rank() > risk.Level.Rank() {
			risk.Level = e.Severity
		}
		risk.Score += e.Score
		anyModules[e.Module] = true
		if e.Confidence == collect.ConfHigh {
			strongModules[e.Module] = true
		}
		switch e.Severity {
		case collect.SevCritical:
			critical++
		case collect.SevHigh:
			high++
		case collect.SevMedium:
			medium++
		}
	}
	for _, f := range a.findings {
		if (f.Module == "events" || f.Module == "sigma" || f.Module == "ioc") && f.Severity.Rank() >= collect.SevHigh.Rank() {
			risk.Score += f.Score
			anyModules[f.Module] = true
			if f.Module == "ioc" {
				// A hit on the analyst's own IOC list is stronger than a
				// heuristic flag: it is the operator saying "this is bad".
				strongModules[f.Module] = true
			}
		}
		if f.Severity.Rank() >= collect.SevHigh.Rank() && f.Severity.Rank() > risk.Level.Rank() &&
			(f.Module == "ioc" || f.Module == "sigma" || f.Module == "events") {
			// These three modules are the analyst's own evidence (an IOC hit, a
			// Sigma rule, a security event): a high finding there is as solid
			// as an entity. A high command-history finding is not — the
			// responder's own shell history reads like an attack — so it stays
			// in the report but does not lift the verdict.
			risk.Level = f.Severity
		}
	}
	for _, ip := range a.ips {
		if ip.Severity.Rank() >= collect.SevHigh.Rank() {
			anyModules["network"] = true
		}
		// A source rated graver than every object is itself the verdict's floor:
		// a brute-force login that worked matters even if nothing ran yet.
		if ip.Severity.Rank() > risk.Level.Rank() {
			risk.Level = ip.Severity
		}
	}
	switch {
	case len(strongModules) >= 2, len(strongModules) >= 1 && len(anyModules) >= 3:
		risk.Confidence = collect.ConfHigh
	case len(strongModules) >= 1, len(anyModules) >= 2 && risk.Score >= 100:
		risk.Confidence = collect.ConfMedium
	case risk.Score > 0:
		risk.Confidence = collect.ConfLow
	default:
		risk.Confidence = collect.ConfLow
	}
	lowConf := risk.Confidence == collect.ConfLow
	capped := false
	if lowConf && risk.Level.Rank() > collect.SevLow.Rank() {
		// Weak evidence must not read as a graver verdict than it is.
		risk.Level = collect.SevLow
		capped = true
	}
	for m := range anyModules {
		risk.Sources = append(risk.Sources, m)
	}
	sort.Strings(risk.Sources)
	risk.Compromised = risk.Level.Rank() >= collect.SevHigh.Rank()

	switch {
	case len(a.entities) == 0 && len(a.ips) == 0:
		risk.Summary = "规则引擎未发现达到阈值的恶意对象。这不等于未被入侵：请核对日志时间窗是否覆盖攻击发生的时间，并查看报告末尾的“采集范围与缺口”。"
	case len(a.entities) == 0:
		// No scored entity, but a source address reached the threshold (an IOC
		// hit, a brute force that worked): say so instead of "nothing found".
		risk.Summary = fmt.Sprintf("未发现达到阈值的本地对象（进程/文件/自启动/账号），但可疑来源地址 %d 个达到阈值", len(a.ips))
	default:
		var parts []string
		if critical > 0 {
			parts = append(parts, fmt.Sprintf("严重 %d", critical))
		}
		if high > 0 {
			parts = append(parts, fmt.Sprintf("高危 %d", high))
		}
		if medium > 0 {
			parts = append(parts, fmt.Sprintf("中危 %d", medium))
		}
		risk.Summary = fmt.Sprintf("发现 %d 个可疑对象(%s)", len(a.entities), strings.Join(parts, "、"))
		if len(a.entities) > 0 {
			risk.Summary += fmt.Sprintf("；最高风险: %s %s", entityTypeName(a.entities[0].Type), a.entities[0].Name)
		}
	}
	if len(a.ips) > 0 {
		top := a.ips[0]
		risk.Summary += fmt.Sprintf("。最可疑来源地址 %s(评分 %d，%s)", top.IP, top.Score, strings.Join(top.Evidence, "，"))
	}
	if capped {
		risk.Summary += "（证据置信度低，风险等级最高只列为低危）"
	}
	return risk
}

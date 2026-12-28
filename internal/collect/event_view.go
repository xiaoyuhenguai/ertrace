package collect

import (
	"sort"
	"strings"
	"time"
)

// Caps for the event collectors: what is kept in memory and on disk.
const (
	eventsFileCap  = 30000 // records written to logs/events.jsonl
	eventAlertCap  = 400   // high/critical records kept in the summary
	eventSignifCap = 1500  // medium+ records kept for the timeline
	eventTimeCap   = 800   // medium+ records that reach the summary
)

// eventCategory maps an event kind onto the attack lifecycle.
func eventCategory(kind string) string {
	switch kind {
	case "logon_fail", "logon_ok", "logon_ok_priv", "logon_explicit", "rdp_auth_ok", "rdp_conn", "rdp_session",
		"session_logon", "brute_success", "share_access", "ntlm_fail", "ssh_denied", "session_opened":
		return CatInitialAccess
	case "log_cleared", "av_disabled", "sysmon_stopped", "audit_off", "defense_disabled", "ban", "unban":
		return CatDefenseEvasion
	case "service_install", "task_create", "account_create", "account_change", "wmi_subscription", "driver_install":
		return CatPersistence
	case "sudo_ok", "sudo_denied", "su_ok", "su_fail":
		return CatPrivEsc
	case "av_detect", "process_tampering", "shutdown_request", "boot_type":
		return CatImpact
	}
	return CatExecution
}

// eventDataText flattens a record's data fields for the evidence column.
func eventDataText(d map[string]string) string {
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+d[k])
	}
	return Clip(strings.Join(parts, " "), 600)
}

// eventIngest is the path every log record takes on either OS: counted,
// attributed to its source address, kept when it matters, written to disk.
// Only counts and the few records that matter stay in memory. Records older
// than the analysis window are counted but not kept, so a log flood from
// before the window cannot crowd out the recent records.
type eventIngest struct {
	sum   *EventSummary
	ew    *EventWriter
	ips   *IPAgg
	win   time.Time
	alert []Event // high / critical
	tline []Event // medium and above
}

// newEventIngest prepares the digest and its JSON-lines file.
func newEventIngest(c *Ctx) (*eventIngest, error) {
	w, err := c.Create("logs/events.jsonl")
	if err != nil {
		return nil, err
	}
	return &eventIngest{sum: &EventSummary{Kinds: map[string]int{}}, ew: NewEventWriter(w, eventsFileCap),
		ips: NewIPAgg(20000), win: c.Window}, nil
}

// keepNewest appends ev to list, evicting the oldest entry once full, so the
// caps hold the most recent records of their severity rather than the first.
func keepNewest(list []Event, ev Event, max int) []Event {
	if len(list) < max {
		return append(list, ev)
	}
	if !ev.T.After(list[0].T) {
		return list
	}
	copy(list, list[1:])
	list[len(list)-1] = ev
	return list
}

// add takes one normalized record. stat is the per-source counter it belongs to.
func (in *eventIngest) add(stat *ChanStat, ev *Event) {
	stat.Events++
	in.sum.AddKind(ev.Kind)
	if !in.win.IsZero() && ev.T.Before(in.win) {
		return // outside the window: counted above, kept nowhere
	}
	if ev.IP != "" {
		ok := strings.HasSuffix(ev.Kind, "_ok")
		fail := ev.Kind == "logon_fail" || ev.Kind == "ntlm_fail" || ev.Kind == "logon_fail_invalid" || ev.Kind == "ssh_denied"
		switch {
		case ok:
			in.ips.Add(ev.IP, ev.Kind, ev.T, ev.User, true)
		case fail:
			in.ips.Add(ev.IP, ev.Kind, ev.T, ev.User, false)
		default:
			// Pre-auth disconnects, web requests and service restarts are
			// evidence about the address but not a failed login: counting
			// them as Fail made every SSH client look like a brute-forcer.
			in.ips.Note(ev.IP, ev.Kind, ev.T, ev.User)
		}
	}
	switch {
	case ev.Sev.Rank() >= SevHigh.Rank():
		in.alert = keepNewest(in.alert, *ev, eventAlertCap)
	}
	// High and critical records belong in the timeline as well: the old
	// switch put them only into alerts, so an account creation or a log wipe
	// never showed up in the attack timeline.
	if ev.Sev.Rank() >= SevMedium.Rank() {
		in.tline = keepNewest(in.tline, *ev, eventSignifCap)
	}
	in.ew.Write(ev)
}

// finish sorts what was kept (newest first) and closes every source's counter.
func (in *eventIngest) finish() {
	newestFirst := func(list []Event) {
		sort.SliceStable(list, func(i, j int) bool { return list[i].T.After(list[j].T) })
	}
	newestFirst(in.alert)
	newestFirst(in.tline)
	in.sum.Alerts = in.alert
	in.sum.Timeline = in.tline[:min(len(in.tline), eventTimeCap)]
	in.sum.IPs = in.ips.List()
	in.sum.Overflow = in.ips.Overflow
}

// findingsFromAlerts turns the kept high-severity records into findings.
func findingsFromAlerts(alerts []Event) []Finding {
	var findings []Finding
	for i := range alerts {
		if len(findings) >= 200 {
			break
		}
		ev := &alerts[i]
		f := Finding{Category: eventCategory(ev.Kind), Title: ev.Src + " " + Clip(ev.Msg, 80), Detail: Clip(ev.Msg, 800),
			Severity: ev.Sev, Confidence: ConfMedium, Score: 60, Time: &ev.T,
			Subjects: []string{"event:" + ev.Src, "record:" + ev.Rec}, Evidence: eventDataText(ev.Data)}
		if ev.Sev == SevCritical {
			f.Score = 90
		}
		if ev.IP != "" {
			f.IPs = []string{ev.IP}
		}
		if ev.User != "" {
			f.Subjects = append(f.Subjects, "user:"+ev.User)
		}
		findings = append(findings, f)
	}
	return findings
}

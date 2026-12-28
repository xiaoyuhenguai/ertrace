package collect

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Severity orders findings from certain compromise to background noise.
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

// Rank returns 5 for critical down to 1 for info, so severities sort numerically.
func (s Severity) Rank() int {
	switch s {
	case SevCritical:
		return 5
	case SevHigh:
		return 4
	case SevMedium:
		return 3
	case SevLow:
		return 2
	}
	return 1
}

// Confidence says how sure the tool is about a finding, independent of how bad it would be.
type Confidence string

const (
	ConfHigh   Confidence = "high"
	ConfMedium Confidence = "medium"
	ConfLow    Confidence = "low"
)

func (c Confidence) Rank() int {
	switch c {
	case ConfHigh:
		return 3
	case ConfMedium:
		return 2
	}
	return 1
}

// Finding categories follow the attack lifecycle an observation belongs to.
const (
	CatInitialAccess  = "initial_access"
	CatExecution      = "execution"
	CatPersistence    = "persistence"
	CatPrivEsc        = "privilege_escalation"
	CatDefenseEvasion = "defense_evasion"
	CatCredential     = "credential_access"
	CatDiscovery      = "discovery"
	CatLateral        = "lateral_movement"
	CatC2             = "command_and_control"
	CatImpact         = "impact"
	CatEnvironment    = "environment"
)

// Finding is one suspicious observation produced by a collector. It is the unit
// the rule engine scores, the report lists and the AI reasons about.
type Finding struct {
	ID         string     `json:"id"`
	Module     string     `json:"module"`
	Category   string     `json:"category"`
	Title      string     `json:"title"`
	Detail     string     `json:"detail,omitempty"`
	Severity   Severity   `json:"severity"`
	Confidence Confidence `json:"confidence,omitempty"`
	Score      int        `json:"score"`
	Time       *time.Time `json:"time,omitempty"`
	IPs        []string   `json:"ips,omitempty"`
	Subjects   []string   `json:"subjects,omitempty"`
	Evidence   string     `json:"evidence,omitempty"`
}

// Event is a normalized, security-relevant record from any log source.
type Event struct {
	T    time.Time         `json:"t"`
	Src  string            `json:"src"`
	Kind string            `json:"kind"`
	Sev  Severity          `json:"sev"`
	IP   string            `json:"ip,omitempty"`
	User string            `json:"user,omitempty"`
	Host string            `json:"host,omitempty"`
	Msg  string            `json:"msg"`
	Data map[string]string `json:"data,omitempty"`
	Rec  string            `json:"rec,omitempty"`
}

// Skip records something the tool could not collect and why, so silence in the
// report is never mistaken for "nothing found".
type Skip struct {
	Module string `json:"module"`
	Item   string `json:"item"`
	Reason string `json:"reason"`
}

// Result is what one collector returns: a JSON document plus its findings.
type Result struct {
	Module   string    `json:"module"`
	File     string    `json:"file"`
	Data     any       `json:"data"`
	Findings []Finding `json:"findings"`
}

// Add appends a finding, filling in module and a stable id.
func (r *Result) Add(f Finding) {
	r.Findings = append(r.Findings, f)
}

// Meta describes the host and the run itself.
type Meta struct {
	Tool        string         `json:"tool"`
	Version     string         `json:"version"`
	Host        string         `json:"host"`
	OS          string         `json:"os"`
	Arch        string         `json:"arch"`
	User        string         `json:"user"`
	Domain      string         `json:"domain,omitempty"`
	Privileged  bool           `json:"privileged"`
	Start       time.Time      `json:"start"`
	Timezone    string         `json:"timezone"`
	BootTime    *time.Time     `json:"boot_time,omitempty"`
	WindowDays  int            `json:"window_days"`
	WindowStart *time.Time     `json:"window_start,omitempty"`
	IPs         []string       `json:"ips,omitempty"`
	Params      map[string]any `json:"params,omitempty"`
	PeakMemMB   float64        `json:"peak_mem_mb"`
	Extra       map[string]any `json:"extra,omitempty"`
}

// Output is everything a collection run produced, before analysis.
type Output struct {
	Meta     *Meta     `json:"meta"`
	Results  []*Result `json:"results"`
	Findings []Finding `json:"findings"`
	Skipped  []Skip    `json:"skipped"`
	IOCs     *IOCs     `json:"-"`
	// Ignore holds the -ignore patterns: objects matching them are left out
	// of the rule-engine verdict and recorded in analysis.json instead.
	Ignore []string `json:"-"`
}

// Process describes a running process on either OS.
type Process struct {
	PID       int        `json:"pid"`
	PPID      int        `json:"ppid"`
	Name      string     `json:"name"`
	Exe       string     `json:"exe,omitempty"`
	Cmdline   string     `json:"cmdline,omitempty"`
	User      string     `json:"user,omitempty"`
	Start     *time.Time `json:"start,omitempty"`
	Session   int        `json:"session,omitempty"`
	Integrity string     `json:"integrity,omitempty"`
	Threads   int        `json:"threads,omitempty"`
	Cwd       string     `json:"cwd,omitempty"`
	Service   string     `json:"service,omitempty"`   // Windows service, or the systemd unit on Linux
	Container string     `json:"container,omitempty"` // container id when the process runs inside one
	Parent    string     `json:"parent,omitempty"`
	Signed    string     `json:"signed,omitempty"`
	Signer    string     `json:"signer,omitempty"`
	Hash      string     `json:"hash,omitempty"`
	Flags     []string   `json:"flags,omitempty"`
}

// HiddenProc is a PID visible through one enumeration path but not another.
type HiddenProc struct {
	PID   int      `json:"pid"`
	Name  string   `json:"name,omitempty"`
	Views []string `json:"views"`
	Note  string   `json:"note,omitempty"`
}

type Processes struct {
	Count  int          `json:"count"`
	Hidden []HiddenProc `json:"hidden,omitempty"`
	Items  []Process    `json:"items"`
}

type Conn struct {
	Proto  string `json:"proto"`
	Local  string `json:"local"`
	Remote string `json:"remote,omitempty"`
	State  string `json:"state"`
	PID    int    `json:"pid,omitempty"`
	Proc   string `json:"proc,omitempty"`
	Exe    string `json:"exe,omitempty"`
}

type DNSRec struct {
	Name  string   `json:"name"`
	Type  string   `json:"type,omitempty"`
	Data  []string `json:"data,omitempty"`
	Count int      `json:"count,omitempty"`
}

type ARPRec struct {
	IP    string `json:"ip"`
	MAC   string `json:"mac"`
	State string `json:"state,omitempty"`
	Iface string `json:"iface,omitempty"`
}

type Network struct {
	Interfaces  []string          `json:"interfaces,omitempty"`
	Listeners   []Conn            `json:"listeners,omitempty"`
	Connections []Conn            `json:"connections,omitempty"`
	DNSCache    []DNSRec          `json:"dns_cache,omitempty"`
	DNSServers  []string          `json:"dns_servers,omitempty"`
	ARP         []ARPRec          `json:"arp,omitempty"`
	Hosts       []string          `json:"hosts_file,omitempty"`
	Shares      []string          `json:"shares,omitempty"`
	Proxy       string            `json:"proxy,omitempty"`
	RDP         map[string]string `json:"rdp,omitempty"`
	Firewall    string            `json:"firewall_rules,omitempty"`
	Extra       map[string]any    `json:"extra,omitempty"`
}

type Session struct {
	ID         int    `json:"id"`
	User       string `json:"user,omitempty"`
	Domain     string `json:"domain,omitempty"`
	State      string `json:"state"`
	ClientName string `json:"client_name,omitempty"`
	ClientIP   string `json:"client_ip,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
}

type Sessions struct {
	Items []Session `json:"items"`
}

type Account struct {
	Name       string     `json:"name"`
	FullName   string     `json:"full_name,omitempty"`
	SID        string     `json:"sid,omitempty"`
	UID        string     `json:"uid,omitempty"`
	Home       string     `json:"home,omitempty"`
	Shell      string     `json:"shell,omitempty"`
	Enabled    *bool      `json:"enabled,omitempty"`
	Admin      bool       `json:"admin,omitempty"`
	LastLogon  *time.Time `json:"last_logon,omitempty"`
	PwdChanged *time.Time `json:"pwd_changed,omitempty"`
	Created    *time.Time `json:"created,omitempty"`
	Flags      []string   `json:"flags,omitempty"`
}

type Accounts struct {
	Items      []Account `json:"items"`
	AdminGroup string    `json:"admin_group,omitempty"`
	Admins     []string  `json:"admins,omitempty"`
	Home       string    `json:"home_base,omitempty"`
}

// Persist is one autostart mechanism entry from either OS.
type Persist struct {
	Kind     string     `json:"kind"`     // run_key, service, driver, scheduled_task, startup_folder, wmi, ifeo, cron, systemd, shell_rc, ...
	Location string     `json:"location"` // where the entry lives (registry path, file path)
	Name     string     `json:"name,omitempty"`
	Command  string     `json:"command,omitempty"` // what it launches (full)
	Target   string     `json:"target,omitempty"`  // resolved executable / script file
	User     string     `json:"user,omitempty"`
	State    string     `json:"state,omitempty"` // enabled/disabled/running
	Signed   string     `json:"signed,omitempty"`
	Signer   string     `json:"signer,omitempty"`
	Mtime    *time.Time `json:"mtime,omitempty"`    // target file modified
	KeyTime  *time.Time `json:"key_time,omitempty"` // entry created/modified
	Flags    []string   `json:"flags,omitempty"`
}

type Persistence struct {
	Items []Persist `json:"items"`
}

type ExecTrace struct {
	Source string     `json:"source"` // userassist, bam, shimcache, amcache, prefetch, mui
	User   string     `json:"user,omitempty"`
	Name   string     `json:"name"`
	Path   string     `json:"path,omitempty"`
	Count  int        `json:"count,omitempty"`
	Last   *time.Time `json:"last,omitempty"`
	First  *time.Time `json:"first,omitempty"`
	Hash   string     `json:"hash,omitempty"`
	Extra  string     `json:"extra,omitempty"`
}

type ExecTraces struct {
	Items []ExecTrace `json:"items"`
}

type FileItem struct {
	Path    string     `json:"path"`
	Size    int64      `json:"size"`
	Mtime   *time.Time `json:"mtime,omitempty"`
	Ctime   *time.Time `json:"ctime,omitempty"`
	Hidden  bool       `json:"hidden,omitempty"`
	ADS     []string   `json:"ads,omitempty"`
	Hash    string     `json:"hash,omitempty"`
	Signed  string     `json:"signed,omitempty"`
	Signer  string     `json:"signer,omitempty"`
	Reasons []string   `json:"reasons,omitempty"`
	Score   int        `json:"score"`
}

type Files struct {
	Roots   []string   `json:"roots,omitempty"`
	Entries int        `json:"entries_scanned"`
	Partial bool       `json:"partial,omitempty"`
	Items   []FileItem `json:"items"`
}

type WebLogInfo struct {
	Path      string     `json:"path"`
	Lines     int        `json:"lines"`
	First     *time.Time `json:"first,omitempty"`
	Last      *time.Time `json:"last,omitempty"`
	Truncated bool       `json:"truncated,omitempty"`
	Format    string     `json:"format,omitempty"`
}

type WebStat struct {
	IP         string         `json:"ip"`
	Requests   int            `json:"requests"`
	Status     map[string]int `json:"status,omitempty"`
	Methods    map[string]int `json:"methods,omitempty"`
	Suspicious int            `json:"suspicious"`
	ScanScore  int            `json:"scan_score,omitempty"`
	ShellHits  int            `json:"shell_hits,omitempty"`
	First      time.Time      `json:"first"`
	Last       time.Time      `json:"last"`
	URIs       []string       `json:"uris,omitempty"`
	UAs        []string       `json:"user_agents,omitempty"`
}

type WebReq struct {
	T      time.Time `json:"t"`
	IP     string    `json:"ip"`
	Method string    `json:"method"`
	URI    string    `json:"uri"`
	Status int       `json:"status"`
	Size   int64     `json:"size"`
	UA     string    `json:"ua,omitempty"`
	Why    string    `json:"why"`
}

type WebResult struct {
	Logs        []WebLogInfo `json:"logs"`
	IPs         []WebStat    `json:"top_ips"`
	Requests    []WebReq     `json:"suspicious_requests,omitempty"`
	Webshells   []FileItem   `json:"webshell_candidates,omitempty"`
	ScanRoots   []string     `json:"scan_roots,omitempty"`
	ScanPartial bool         `json:"scan_partial,omitempty"`
}

type History struct {
	User       string   `json:"user,omitempty"`
	Source     string   `json:"source"`
	Path       string   `json:"path"`
	Lines      int      `json:"lines"`
	Suspicious []string `json:"suspicious,omitempty"`
	Entries    []string `json:"entries,omitempty"` // most recent commands, for context
}

type Histories struct {
	Items []History `json:"items"`
}

type KernelInfo struct {
	Modules     []string `json:"modules,omitempty"`
	Hidden      []string `json:"hidden_candidates,omitempty"`
	Preload     string   `json:"ld_preload_file,omitempty"`
	PreloadPIDs []int    `json:"ld_preload_pids,omitempty"`
	Dmesg       []string `json:"dmesg,omitempty"`
	Notes       []string `json:"notes,omitempty"`
}

type IOCMatches struct {
	Items []IOCMatch `json:"items"`
}

type IOCMatch struct {
	Type  string   `json:"type"` // ip, domain, hash
	Value string   `json:"value"`
	Where []string `json:"where"`
	Kind  string   `json:"kind,omitempty"`
}

// IPStat aggregates log/activity evidence about one source address.
type IPStat struct {
	IP       string         `json:"ip"`
	First    time.Time      `json:"first"`
	Last     time.Time      `json:"last"`
	Fail     int            `json:"fail"`
	OK       int            `json:"ok"`
	LastOK   *time.Time     `json:"last_ok,omitempty"`   // when the last success happened
	LastFail *time.Time     `json:"last_fail,omitempty"` // when the last failure happened
	Kinds    map[string]int `json:"kinds,omitempty"`
	Users    []string       `json:"users,omitempty"`
	Sample   []string       `json:"evidence,omitempty"`
	Source   string         `json:"source,omitempty"`
}

type IPStats struct {
	Items []IPStat `json:"items"`
}

// ChanStat reports how much of one log source was actually read.
type ChanStat struct {
	Name    string `json:"name"`
	Events  int    `json:"events"`
	Dropped int    `json:"dropped,omitempty"`
	Error   string `json:"error,omitempty"`
}

// EventSummary is what a log collector keeps in memory: counts and the few
// records that matter. The full, capped event stream goes to disk as JSONL.
type EventSummary struct {
	Sources  []ChanStat     `json:"sources"`
	Kinds    map[string]int `json:"kinds"`
	IPs      []IPStat       `json:"ip_stats"`
	Alerts   []Event        `json:"alerts"`      // high / critical records
	Timeline []Event        `json:"significant"` // records worth a timeline
	Overflow int            `json:"ip_overflow,omitempty"`
}

// AddKind counts an event kind.
func (s *EventSummary) AddKind(kind string) {
	if s.Kinds == nil {
		s.Kinds = map[string]int{}
	}
	s.Kinds[kind]++
}

// EventWriter streams events as JSON lines and stops writing at a cap, so a
// flood of log records costs disk but never memory.
type EventWriter struct {
	mu      sync.Mutex
	enc     *json.Encoder
	n       int
	cap     int
	Dropped int
}

func NewEventWriter(w io.Writer, cap int) *EventWriter {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return &EventWriter{enc: enc, cap: cap}
}

// Write returns false once the cap is reached; the event is dropped either way.
func (e *EventWriter) Write(ev *Event) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.n >= e.cap {
		e.Dropped++
		return false
	}
	e.n++
	_ = e.enc.Encode(ev)
	return true
}

// TimePtr returns nil for the zero time, keeping JSON output clean.
func TimePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

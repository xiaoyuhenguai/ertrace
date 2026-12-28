package collect

import (
	"bufio"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// IPAgg accumulates per-source-address evidence from logs without letting a
// distributed flood grow memory: at most max addresses are tracked, with
// bounded per-address detail, and the rest are counted as overflow.
type IPAgg struct {
	m        map[string]*IPStat
	max      int
	Overflow int
}

func NewIPAgg(max int) *IPAgg {
	if max <= 0 {
		max = 5000
	}
	return &IPAgg{m: make(map[string]*IPStat), max: max}
}

const (
	ipAggMaxUsers  = 50
	ipAggMaxSample = 12
)

// Add records one observation about ip. ok marks a successful authentication.
func (a *IPAgg) Add(ip, kind string, t time.Time, user string, ok bool) {
	if s := a.entry(ip, kind, t, user); s != nil {
		if ok {
			s.OK++
			if !t.IsZero() && (s.LastOK == nil || t.After(*s.LastOK)) {
				s.LastOK = TimePtr(t)
			}
		} else {
			s.Fail++
			if !t.IsZero() && (s.LastFail == nil || t.After(*s.LastFail)) {
				s.LastFail = TimePtr(t)
			}
		}
	}
}

// Note records an observation that is evidence about ip but is neither an
// authentication success nor a failure: a pre-auth disconnect, a web request,
// a service restart. It must not feed the Fail tally, or a client that opens
// and drops an SSH connection looks like a password guess, and "many failures
// then a success" would be declared on the responder's own session.
func (a *IPAgg) Note(ip, kind string, t time.Time, user string) {
	a.entry(ip, kind, t, user)
}

// entry finds or creates the statistics of ip and folds one observation into
// them, returning nil when the address table is full.
func (a *IPAgg) entry(ip, kind string, t time.Time, user string) *IPStat {
	ip = NormalizeIP(ip)
	if ip == "" || ParseIP(ip) == nil {
		return nil
	}
	s := a.m[ip]
	if s == nil {
		if len(a.m) >= a.max {
			a.Overflow++
			return nil
		}
		s = &IPStat{IP: ip, First: t, Last: t, Kinds: map[string]int{}}
		a.m[ip] = s
	}
	if !t.IsZero() {
		if s.First.IsZero() || t.Before(s.First) {
			s.First = t
		}
		if t.After(s.Last) {
			s.Last = t
		}
	}
	if len(s.Kinds) < 60 || s.Kinds[kind] > 0 {
		s.Kinds[kind]++
	}
	if user != "" {
		s.Users = AppendBounded(s.Users, user, ipAggMaxUsers)
	}
	if len(s.Sample) < ipAggMaxSample {
		ts := ""
		if !t.IsZero() {
			ts = t.Format("2006-01-02 15:04:05")
		}
		s.Sample = append(s.Sample, strings.TrimSpace(kind+" "+ts+" "+user))
	}
	return s
}

// Get returns the live stats for ip, or nil.
func (a *IPAgg) Get(ip string) *IPStat { return a.m[NormalizeIP(ip)] }

// List returns stats sorted by Fail then OK, descending.
func (a *IPAgg) List() []IPStat {
	out := make([]IPStat, 0, len(a.m))
	for _, s := range a.m {
		out = append(out, *s)
	}
	sort.SliceStable(out, func(i, j int) bool {
		si, sj := out[i].Fail+out[i].OK*10, out[j].Fail+out[j].OK*10
		return si > sj || (si == sj && out[i].IP < out[j].IP)
	})
	return out
}

// Len is the number of tracked addresses.
func (a *IPAgg) Len() int { return len(a.m) }

// IOCs is a user-supplied indicator list (one IP, domain or hash per line).
type IOCs struct {
	IPs     map[string]bool
	Domains []string // lowercased; matched as substrings
	Hashes  map[string]bool
	Count   int
}

var reHash = regexp.MustCompile(`^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)

// LoadIOCs parses an indicator file. Lines it cannot classify are ignored.
func LoadIOCs(path string) (*IOCs, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	set := &IOCs{IPs: map[string]bool{}, Hashes: map[string]bool{}}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		v := strings.TrimSpace(sc.Text())
		if i := strings.IndexAny(v, "#;"); i >= 0 {
			v = strings.TrimSpace(v[:i])
		}
		v = strings.ToLower(strings.Trim(v, `",`))
		switch {
		case v == "":
		case ParseIP(v) != nil:
			set.IPs[NormalizeIP(v)] = true
			set.Count++
		case reHash.MatchString(v):
			set.Hashes[v] = true
			set.Count++
		case strings.Contains(v, ".") && !strings.ContainsAny(v, "/: "):
			set.Domains = append(set.Domains, v)
			set.Count++
		}
	}
	return set, sc.Err()
}

// MatchText reports the first indicator contained in s. Addresses only match
// on token boundaries so 1.2.3.4 does not hit 11.2.3.45.
func (set *IOCs) MatchText(s string) (kind, value string) {
	if set == nil || set.Count == 0 || s == "" {
		return "", ""
	}
	ls := strings.ToLower(s)
	for ip := range set.IPs {
		i := strings.Index(ls, ip)
		for i >= 0 {
			if (i == 0 || !isAddrByte(ls[i-1])) && (i+len(ip) == len(ls) || !isAddrByte(ls[i+len(ip)])) {
				return "ip", ip
			}
			next := strings.Index(ls[i+1:], ip)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	for _, d := range set.Domains {
		if strings.Contains(ls, d) {
			return "domain", d
		}
	}
	for h := range set.Hashes {
		if strings.Contains(ls, h) {
			return "hash", h
		}
	}
	return "", ""
}

// MatchHash reports whether a hash is on the list.
func (set *IOCs) MatchHash(h string) bool {
	return set != nil && set.Hashes[strings.ToLower(h)]
}

// MatchIP reports whether an address is on the list.
func (set *IOCs) MatchIP(ip string) bool {
	ip = NormalizeIP(ip)
	return set != nil && set.IPs[ip]
}

// isAddrByte says whether b can belong to a longer address token.
func isAddrByte(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F' || b == '.' || b == ':'
}

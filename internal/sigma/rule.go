package sigma

import "strings"

// Rule is one compiled Sigma detection rule. Only the parts needed to match
// events are kept; the descriptive fields are carried along for findings.
type Rule struct {
	Title       string
	ID          string
	Status      string
	Description string
	Level       string
	Tags        []string
	Logsource   map[string]string
	Condition   string
	File        string

	selections []*selection
	names      []string
	cond       condNode
}

// MatchLower evaluates the rule against fields whose keys are already
// lower-case. The rule set normalises keys once per event before calling it.
func (r *Rule) MatchLower(lf map[string]string) bool {
	m := make(map[string]bool, len(r.selections))
	for _, s := range r.selections {
		m[s.name] = s.match(lf)
	}
	return r.cond.eval(m, r.names)
}

// Match evaluates the rule against an event given as field -> value. Field
// names are compared case-insensitively, as Sigma implementations do.
func (r *Rule) Match(fields map[string]string) bool {
	lf := make(map[string]string, len(fields))
	for k, v := range fields {
		lf[strings.ToLower(k)] = v
	}
	return r.MatchLower(lf)
}

// RuleSet is a collection of compiled rules plus the files that were skipped.
type RuleSet struct {
	rules   []*Rule
	Skipped []string
}

func (rs *RuleSet) Len() int { return len(rs.rules) }

func (rs *RuleSet) Rules() []*Rule { return rs.rules }

// Match returns every rule that matches the event.
func (rs *RuleSet) Match(fields map[string]string) []*Rule {
	lf := make(map[string]string, len(fields))
	for k, v := range fields {
		lf[strings.ToLower(k)] = v
	}
	var out []*Rule
	for _, r := range rs.rules {
		if r.MatchLower(lf) {
			out = append(out, r)
		}
	}
	return out
}

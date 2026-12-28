package sigma

import (
	"fmt"
	"regexp"
	"strings"
)

// selection is one named block under "detection". A block is one of:
//   - a mapping of field -> value(s), all of which must match (AND);
//   - a list of mappings, any of which may match (OR);
//   - a list of keywords, any of which may appear in any field (OR).
type selection struct {
	name     string
	fields   []fieldClause // AND-ed; used for the mapping form
	maps     [][]fieldClause
	keywords []string
}

func (s *selection) match(lf map[string]string) bool {
	for _, m := range s.maps {
		if matchAll(m, lf) {
			return true
		}
	}
	for _, kw := range s.keywords {
		if keywordHit(kw, lf) {
			return true
		}
	}
	if len(s.fields) > 0 {
		return matchAll(s.fields, lf)
	}
	return false
}

func matchAll(clauses []fieldClause, lf map[string]string) bool {
	for i := range clauses {
		if !clauses[i].match(lf) {
			return false
		}
	}
	return true
}

type fieldClause struct {
	field    string // lower-case field name
	patterns []string
	mods     map[string]bool
	regexes  []*regexp.Regexp
	null     bool
}

func (fc *fieldClause) match(lf map[string]string) bool {
	hay, ok := lf[fc.field]
	if fc.null {
		return !ok || strings.TrimSpace(hay) == ""
	}
	if !ok {
		return false
	}
	if len(fc.regexes) > 0 {
		if fc.mods["all"] {
			for _, re := range fc.regexes {
				if !re.MatchString(hay) {
					return false
				}
			}
			return true
		}
		for _, re := range fc.regexes {
			if re.MatchString(hay) {
				return true
			}
		}
		return false
	}
	if len(fc.patterns) == 0 {
		return false
	}
	cased := fc.mods["cased"]
	if fc.mods["all"] {
		for _, p := range fc.patterns {
			if !matchOne(fc.mods, hay, p, cased) {
				return false
			}
		}
		return true
	}
	for _, p := range fc.patterns {
		if matchOne(fc.mods, hay, p, cased) {
			return true
		}
	}
	return false
}

func matchOne(mods map[string]bool, hay, pat string, cased bool) bool {
	if !cased {
		hay, pat = strings.ToLower(hay), strings.ToLower(pat)
	}
	switch {
	case mods["contains"]:
		return strings.Contains(hay, pat)
	case mods["startswith"]:
		return strings.HasPrefix(hay, pat)
	case mods["endswith"]:
		return strings.HasSuffix(hay, pat)
	}
	if strings.ContainsAny(pat, "*?") {
		return wildcardMatch(pat, hay)
	}
	return hay == pat
}

// wildcardMatch matches pat where '*' spans any run of characters and '?'
// matches exactly one character. Both sides must already be lower-cased when
// the comparison is meant to be case-insensitive.
func wildcardMatch(pat, s string) bool {
	p, t := []rune(pat), []rune(s)
	pi, ti, star, mark := 0, 0, -1, 0
	for ti < len(t) {
		switch {
		case pi < len(p) && (p[pi] == '*' || p[pi] == '?'):
			if p[pi] == '?' {
				pi++
				ti++
				continue
			}
			star, mark = pi, ti
			pi++
		case pi < len(p) && p[pi] == t[ti]:
			pi++
			ti++
		case star >= 0:
			pi = star + 1
			mark++
			ti = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func keywordHit(kw string, lf map[string]string) bool {
	if kw == "" {
		return false
	}
	lkw := strings.ToLower(kw)
	wild := strings.ContainsAny(lkw, "*?")
	for _, v := range lf {
		lv := strings.ToLower(v)
		if wild {
			if wildcardMatch(lkw, lv) {
				return true
			}
		} else if strings.Contains(lv, lkw) {
			return true
		}
	}
	return false
}

// compileClause turns one "Field|mod|mod: value" entry into a matcher.
func compileClause(rawKey string, val any) (fieldClause, error) {
	fc := fieldClause{mods: map[string]bool{}}
	parts := strings.Split(rawKey, "|")
	fc.field = strings.ToLower(strings.TrimSpace(parts[0]))
	for _, m := range parts[1:] {
		fc.mods[strings.ToLower(strings.TrimSpace(m))] = true
	}
	switch v := val.(type) {
	case nil:
		fc.null = true
	case []any:
		for _, e := range v {
			fc.patterns = append(fc.patterns, scalarString(e))
		}
	default:
		fc.patterns = append(fc.patterns, scalarString(v))
	}
	if fc.mods["re"] {
		for _, p := range fc.patterns {
			expr := p
			if !fc.mods["cased"] {
				expr = "(?i)" + expr
			}
			re, err := regexp.Compile(expr)
			if err != nil {
				return fc, fmt.Errorf("field %s: invalid regex %q: %w", rawKey, p, err)
			}
			fc.regexes = append(fc.regexes, re)
		}
		fc.patterns = nil
	}
	return fc, nil
}

func scalarString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case bool:
		if t {
			return "true"
		}
		return "false"
	case string:
		return t
	default:
		return fmt.Sprint(t)
	}
}

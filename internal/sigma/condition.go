package sigma

import (
	"fmt"
	"strconv"
	"strings"
)

// Condition expressions are evaluated against the set of selection names that
// matched an event. Supported syntax: and, or, not, parentheses, "1 of X",
// "any of X", "all of X" and "N of X", where X is a selection name, "them", or
// a prefix pattern such as "selection*".

type condNode interface {
	eval(m map[string]bool, names []string) bool
}

type condIdent struct{ name string }

func (c condIdent) eval(m map[string]bool, names []string) bool {
	if c.name == "them" {
		if len(names) == 0 {
			return false
		}
		for _, n := range names {
			if !m[n] {
				return false
			}
		}
		return true
	}
	return matchedAny(c.name, m, names)
}

func selTargets(pattern string, names []string) []string {
	var out []string
	if pattern == "them" {
		return append(out, names...)
	}
	star := strings.HasSuffix(pattern, "*")
	prefix := strings.TrimSuffix(pattern, "*")
	for _, n := range names {
		if n == pattern || star && strings.HasPrefix(n, prefix) {
			out = append(out, n)
		}
	}
	return out
}

func matchSelName(pattern string, m map[string]bool, names []string) int {
	n := 0
	for _, s := range selTargets(pattern, names) {
		if m[s] {
			n++
		}
	}
	return n
}

func matchedAny(pattern string, m map[string]bool, names []string) bool {
	return matchSelName(pattern, m, names) > 0
}

type condNot struct{ x condNode }

func (c condNot) eval(m map[string]bool, names []string) bool { return !c.x.eval(m, names) }

type condAnd struct{ a, b condNode }

func (c condAnd) eval(m map[string]bool, names []string) bool {
	return c.a.eval(m, names) && c.b.eval(m, names)
}

type condOr struct{ a, b condNode }

func (c condOr) eval(m map[string]bool, names []string) bool {
	return c.a.eval(m, names) || c.b.eval(m, names)
}

// condQuant is "N of pattern"; n < 0 means every target must match.
type condQuant struct {
	n       int
	pattern string
}

func (c condQuant) eval(m map[string]bool, names []string) bool {
	targets := selTargets(c.pattern, names)
	if len(targets) == 0 {
		return false
	}
	hit := matchSelName(c.pattern, m, names)
	if c.n < 0 {
		return hit == len(targets)
	}
	return hit >= c.n
}

type condTok struct {
	kind string // word, number, (, ), and, or, not, of
	text string
}

func isCondWordChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '_' || c == '*' || c == '-' || c == '.' || c == '/'
}

func lexCondition(s string) ([]condTok, error) {
	var out []condTok
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(' || c == ')':
			out = append(out, condTok{kind: string(c)})
			i++
		case isCondWordChar(c):
			j := i
			for j < len(s) && isCondWordChar(s[j]) {
				j++
			}
			w := s[i:j]
			i = j
			lw := strings.ToLower(w)
			switch lw {
			case "and", "or", "not", "of":
				out = append(out, condTok{kind: lw, text: lw})
			default:
				kind := "word"
				if _, err := strconv.Atoi(w); err == nil {
					kind = "number"
				}
				out = append(out, condTok{kind: kind, text: w})
			}
		default:
			return nil, fmt.Errorf("condition: unexpected character %q", string(c))
		}
	}
	return out, nil
}

type condParser struct {
	toks []condTok
	pos  int
}

func (p *condParser) peek() (condTok, bool) {
	if p.pos >= len(p.toks) {
		return condTok{}, false
	}
	return p.toks[p.pos], true
}

func (p *condParser) next() (condTok, bool) {
	t, ok := p.peek()
	if ok {
		p.pos++
	}
	return t, ok
}

func (p *condParser) parseOr() (condNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind != "or" {
			return left, nil
		}
		p.pos++
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = condOr{left, right}
	}
}

func (p *condParser) parseAnd() (condNode, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind != "and" {
			return left, nil
		}
		p.pos++
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = condAnd{left, right}
	}
}

func (p *condParser) parseNot() (condNode, error) {
	t, ok := p.peek()
	if !ok {
		return nil, fmt.Errorf("condition: unexpected end of expression")
	}
	if t.kind == "not" {
		p.pos++
		x, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return condNot{x}, nil
	}
	return p.parsePrimary()
}

func (p *condParser) parsePrimary() (condNode, error) {
	t, ok := p.next()
	if !ok {
		return nil, fmt.Errorf("condition: unexpected end of expression")
	}
	switch t.kind {
	case "(":
		x, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		cl, ok := p.next()
		if !ok || cl.kind != ")" {
			return nil, fmt.Errorf("condition: missing ')'")
		}
		return x, nil
	case "word", "number":
		lw := strings.ToLower(t.text)
		if nxt, ok := p.peek(); ok && nxt.kind == "of" {
			p.pos++
			pat, ok := p.next()
			if !ok || pat.kind != "word" {
				return nil, fmt.Errorf("condition: '%s of' needs a selection name or pattern", t.text)
			}
			switch lw {
			case "all":
				return condQuant{n: -1, pattern: pat.text}, nil
			case "any":
				return condQuant{n: 1, pattern: pat.text}, nil
			default:
				n, err := strconv.Atoi(t.text)
				if err != nil || n < 1 {
					return nil, fmt.Errorf("condition: invalid quantifier %q", t.text)
				}
				return condQuant{n: n, pattern: pat.text}, nil
			}
		}
		if t.kind == "number" {
			return nil, fmt.Errorf("condition: unexpected number %q", t.text)
		}
		return condIdent{name: t.text}, nil
	default:
		return nil, fmt.Errorf("condition: unexpected token %q", t.text)
	}
}

func parseCondition(s string) (condNode, error) {
	toks, err := lexCondition(s)
	if err != nil {
		return nil, err
	}
	if len(toks) == 0 {
		return nil, fmt.Errorf("condition: empty expression")
	}
	p := &condParser{toks: toks}
	n, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("condition: unexpected token %q", p.toks[p.pos].text)
	}
	return n, nil
}

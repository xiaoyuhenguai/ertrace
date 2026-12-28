package sigma

import (
	"fmt"
	"strconv"
	"strings"
)

// trySplitYAMLKey splits "key: rest" outside quotes. The colon must be followed
// by a space or end the line.
func trySplitYAMLKey(s string) (key, rest string, ok bool) {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote == '"' {
			if c == '\\' {
				i++
			} else if c == '"' {
				quote = 0
			}
			continue
		}
		if quote == '\'' {
			if c == '\'' {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == ':' && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t') {
			return unquoteYAMLKey(strings.TrimSpace(s[:i])), strings.TrimSpace(s[i+1:]), true
		}
	}
	return "", "", false
}

func unquoteYAMLKey(k string) string {
	if len(k) >= 2 && (k[0] == '"' && k[len(k)-1] == '"' || k[0] == '\'' && k[len(k)-1] == '\'') {
		if v, err := unquoteYAML(k); err == nil {
			return v
		}
	}
	return k
}

func unquoteYAML(s string) (string, error) {
	if len(s) < 2 {
		return "", fmt.Errorf("unterminated quoted string")
	}
	if s[0] == '\'' {
		if s[len(s)-1] != '\'' {
			return "", fmt.Errorf("unterminated single-quoted string")
		}
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	if s[0] == '"' {
		if s[len(s)-1] != '"' {
			return "", fmt.Errorf("unterminated double-quoted string")
		}
		if v, err := strconv.Unquote(s); err == nil {
			return v, nil
		}
		// YAML accepts escapes Go does not know (\/, \e, \N); handle the common ones.
		body := s[1 : len(s)-1]
		var b strings.Builder
		for i := 0; i < len(body); i++ {
			c := body[i]
			if c != '\\' || i+1 >= len(body) {
				b.WriteByte(c)
				continue
			}
			i++
			switch body[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '\\', '"', '/', '\'':
				b.WriteByte(body[i])
			case 'u':
				if i+4 < len(body) {
					if v, err := strconv.ParseUint(body[i+1:i+5], 16, 32); err == nil {
						b.WriteRune(rune(v))
						i += 4
						continue
					}
				}
				b.WriteByte('u')
			default:
				b.WriteByte('\\')
				b.WriteByte(body[i])
			}
		}
		return b.String(), nil
	}
	return s, nil
}

func parseYAMLScalar(s string) (any, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	switch s[0] {
	case '"', '\'':
		return unquoteYAML(s)
	case '[':
		if !strings.HasSuffix(s, "]") {
			return nil, fmt.Errorf("unterminated inline list")
		}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if inner == "" {
			return []any{}, nil
		}
		parts := splitTopLevel(inner, ',')
		out := make([]any, 0, len(parts))
		for _, p := range parts {
			v, err := parseYAMLScalar(p)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case '{':
		if s == "{}" {
			return map[string]any{}, nil
		}
	}
	switch strings.ToLower(s) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null", "~":
		return nil, nil
	}
	return s, nil
}

// splitTopLevel splits s on sep, ignoring separators inside quotes or brackets.
func splitTopLevel(s string, sep byte) []string {
	var out []string
	var quote byte
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '[', '{':
			depth++
		case ']', '}':
			depth--
		case sep:
			if depth == 0 {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	out = append(out, strings.TrimSpace(s[start:]))
	return out
}

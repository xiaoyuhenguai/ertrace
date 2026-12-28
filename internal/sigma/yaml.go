package sigma

import (
	"fmt"
	"strings"
)

// This file is a small YAML subset reader that covers what Sigma rule files
// use: nested mappings and sequences, quoted and plain scalars, inline lists
// and literal/folded block scalars. It exists so the project keeps its zero
// third-party dependency promise; it is not a general YAML implementation.

type yamlLine struct {
	indent int
	text   string
	num    int
}

func parseYAML(data []byte) (any, error) {
	lines, err := scanYAMLLines(string(data))
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return nil, nil
	}
	v, next, err := parseYAMLNode(lines, 0, lines[0].indent)
	if err != nil {
		return nil, err
	}
	if next < len(lines) {
		return nil, fmt.Errorf("line %d: unexpected indentation", lines[next].num)
	}
	return v, nil
}

func scanYAMLLines(src string) ([]yamlLine, error) {
	var out []yamlLine
	for i, raw := range strings.Split(src, "\n") {
		raw = strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || trimmed == "---" || trimmed == "..." {
			continue
		}
		indent := 0
		for indent < len(raw) && raw[indent] == ' ' {
			indent++
		}
		if indent < len(raw) && raw[indent] == '\t' {
			return nil, fmt.Errorf("line %d: tabs are not allowed for indentation", i+1)
		}
		text := stripYAMLComment(raw[indent:])
		text = strings.TrimRight(text, " \t")
		if text == "" {
			continue
		}
		out = append(out, yamlLine{indent: indent, text: text, num: i + 1})
	}
	return out, nil
}

// stripYAMLComment removes a trailing "# comment" that is outside quotes and
// preceded by whitespace, so values such as "a#b" or URLs stay intact.
func stripYAMLComment(s string) string {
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
		if c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return s[:i]
		}
	}
	return s
}

func isSeqLine(text string) bool { return text == "-" || strings.HasPrefix(text, "- ") }

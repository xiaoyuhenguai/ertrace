package sigma

import (
	"fmt"
	"strings"
)

func parseYAMLNode(lines []yamlLine, i, indent int) (any, int, error) {
	if i >= len(lines) {
		return nil, i, nil
	}
	if isSeqLine(lines[i].text) {
		return parseYAMLSeq(lines, i, indent)
	}
	return parseYAMLMap(lines, i, indent)
}

func parseYAMLMap(lines []yamlLine, i, indent int) (map[string]any, int, error) {
	m := map[string]any{}
	for i < len(lines) {
		ln := lines[i]
		if ln.indent < indent {
			break
		}
		if ln.indent > indent {
			return nil, i, fmt.Errorf("line %d: unexpected indentation", ln.num)
		}
		if isSeqLine(ln.text) {
			break
		}
		key, rest, ok := trySplitYAMLKey(ln.text)
		if !ok {
			return nil, i, fmt.Errorf("line %d: expected 'key: value'", ln.num)
		}
		i++
		switch {
		case rest == "|" || rest == "|-" || rest == "|+" || rest == ">" || rest == ">-" || rest == ">+":
			block, ni := parseBlockScalar(lines, i, indent, rest[0] == '>')
			m[key] = block
			i = ni
		case rest == "":
			if i < len(lines) && lines[i].indent > indent {
				v, ni, err := parseYAMLNode(lines, i, lines[i].indent)
				if err != nil {
					return nil, i, err
				}
				m[key] = v
				i = ni
			} else if i < len(lines) && lines[i].indent == indent && isSeqLine(lines[i].text) {
				// YAML allows a sequence at the same indentation as its key.
				v, ni, err := parseYAMLSeq(lines, i, indent)
				if err != nil {
					return nil, i, err
				}
				m[key] = v
				i = ni
			} else {
				m[key] = nil
			}
		default:
			v, err := parseYAMLScalar(rest)
			if err != nil {
				return nil, i, fmt.Errorf("line %d: %w", ln.num, err)
			}
			m[key] = v
		}
	}
	return m, i, nil
}

func parseYAMLSeq(lines []yamlLine, i, indent int) ([]any, int, error) {
	var out []any
	for i < len(lines) {
		ln := lines[i]
		if ln.indent != indent || !isSeqLine(ln.text) {
			break
		}
		content := strings.TrimSpace(strings.TrimPrefix(ln.text, "-"))
		i++
		if content == "" {
			if i < len(lines) && lines[i].indent > indent {
				v, ni, err := parseYAMLNode(lines, i, lines[i].indent)
				if err != nil {
					return nil, i, err
				}
				out = append(out, v)
				i = ni
			} else {
				out = append(out, nil)
			}
			continue
		}
		// "- key: value" starts a mapping item; its remaining keys sit on the
		// following lines with a deeper indentation.
		if _, _, ok := trySplitYAMLKey(content); ok {
			sub := []yamlLine{{indent: indent + 2, text: content, num: ln.num}}
			j := i
			for j < len(lines) && lines[j].indent > indent {
				sub = append(sub, lines[j])
				j++
			}
			v, ni, err := parseYAMLMap(sub, 0, sub[0].indent)
			if err != nil {
				return nil, i, err
			}
			if ni < len(sub) {
				return nil, i, fmt.Errorf("line %d: inconsistent indentation in list item", sub[ni].num)
			}
			out = append(out, v)
			i = j
			continue
		}
		v, err := parseYAMLScalar(content)
		if err != nil {
			return nil, i, fmt.Errorf("line %d: %w", ln.num, err)
		}
		out = append(out, v)
	}
	return out, i, nil
}

func parseBlockScalar(lines []yamlLine, i, parent int, folded bool) (string, int) {
	j := i
	minIndent := -1
	for j < len(lines) && lines[j].indent > parent {
		if minIndent < 0 || lines[j].indent < minIndent {
			minIndent = lines[j].indent
		}
		j++
	}
	if j == i {
		return "", i
	}
	parts := make([]string, j-i)
	for k := i; k < j; k++ {
		parts[k-i] = strings.Repeat(" ", lines[k].indent-minIndent) + lines[k].text
	}
	sep := "\n"
	if folded {
		sep = " "
	}
	return strings.Join(parts, sep), j
}

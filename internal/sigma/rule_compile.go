package sigma

import (
	"fmt"
	"sort"
	"strings"
)

// compileRule turns the parsed YAML tree of one rule into a Rule.
func compileRule(doc any, file string) (*Rule, error) {
	m, ok := doc.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("rule is not a mapping")
	}
	r := &Rule{File: file}
	r.Title = scalarString(m["title"])
	r.ID = scalarString(m["id"])
	r.Status = scalarString(m["status"])
	r.Description = scalarString(m["description"])
	r.Level = strings.ToLower(scalarString(m["level"]))
	if r.Title == "" {
		return nil, fmt.Errorf("missing title")
	}
	if r.Level == "" {
		r.Level = "medium"
	}
	switch tags := m["tags"].(type) {
	case []any:
		for _, t := range tags {
			r.Tags = append(r.Tags, scalarString(t))
		}
	case string:
		r.Tags = []string{tags}
	}
	if ls, ok := m["logsource"].(map[string]any); ok {
		r.Logsource = map[string]string{}
		for k, v := range ls {
			r.Logsource[k] = scalarString(v)
		}
	}
	det, ok := m["detection"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("missing detection block")
	}
	r.Condition = scalarString(det["condition"])
	if r.Condition == "" {
		return nil, fmt.Errorf("missing detection.condition")
	}
	keys := make([]string, 0, len(det))
	for k := range det {
		if k != "condition" && k != "timeframe" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, name := range keys {
		sel, err := compileSelection(name, det[name])
		if err != nil {
			return nil, fmt.Errorf("selection %q: %w", name, err)
		}
		r.selections = append(r.selections, sel)
		r.names = append(r.names, name)
	}
	cond, err := parseCondition(r.Condition)
	if err != nil {
		return nil, err
	}
	r.cond = cond
	return r, nil
}

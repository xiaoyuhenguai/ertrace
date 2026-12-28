package sigma

import (
	"fmt"
	"sort"
)

// compileSelection compiles one named detection block.
func compileSelection(name string, val any) (*selection, error) {
	sel := &selection{name: name}
	switch v := val.(type) {
	case map[string]any:
		clauses, err := compileFieldMap(v)
		if err != nil {
			return nil, err
		}
		sel.fields = clauses
	case []any:
		hasMap := false
		for _, e := range v {
			if _, ok := e.(map[string]any); ok {
				hasMap = true
				break
			}
		}
		if hasMap {
			for _, e := range v {
				em, ok := e.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("list mixes mappings and plain values")
				}
				clauses, err := compileFieldMap(em)
				if err != nil {
					return nil, err
				}
				sel.maps = append(sel.maps, clauses)
			}
		} else {
			for _, e := range v {
				sel.keywords = append(sel.keywords, scalarString(e))
			}
		}
	default:
		// A bare scalar selection is a one-keyword search.
		sel.keywords = append(sel.keywords, scalarString(v))
	}
	return sel, nil
}

func compileFieldMap(m map[string]any) ([]fieldClause, error) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]fieldClause, 0, len(keys))
	for _, k := range keys {
		fc, err := compileClause(k, m[k])
		if err != nil {
			return nil, err
		}
		out = append(out, fc)
	}
	return out, nil
}

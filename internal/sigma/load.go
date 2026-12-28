package sigma

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Parse compiles the YAML text of a single rule. File is left empty.
func Parse(data []byte) (*Rule, error) {
	doc, err := parseYAML(data)
	if err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, fmt.Errorf("empty rule")
	}
	return compileRule(doc, "")
}

// LoadDir loads every .yml/.yaml rule under dir (recursively). Files that are
// not valid rules are recorded in RuleSet.Skipped instead of failing the whole
// load, so one broken community rule cannot disable the others.
func LoadDir(dir string) (*RuleSet, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return LoadFile(dir)
	}
	var paths []string
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && path != dir {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext == ".yml" || ext == ".yaml" {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	rs := &RuleSet{}
	for _, p := range paths {
		r, err := loadRuleFile(p)
		if err != nil {
			rs.Skipped = append(rs.Skipped, fmt.Sprintf("%s: %v", p, err))
			continue
		}
		rs.rules = append(rs.rules, r)
	}
	return rs, nil
}

// LoadFile loads one rule file.
func LoadFile(path string) (*RuleSet, error) {
	r, err := loadRuleFile(path)
	if err != nil {
		return nil, err
	}
	return &RuleSet{rules: []*Rule{r}}, nil
}

func loadRuleFile(path string) (*Rule, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > 2<<20 {
		return nil, fmt.Errorf("规则文件超过 2MB")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	doc, err := parseYAML(data)
	if err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, fmt.Errorf("空文件")
	}
	return compileRule(doc, filepath.Base(path))
}

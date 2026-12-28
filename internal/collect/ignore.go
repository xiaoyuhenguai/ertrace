package collect

import (
	"bufio"
	"os"
	"strings"
)

// LoadIgnore reads an ignore list: one pattern per line, blank lines and lines
// starting with # are skipped. A pattern with * or ? is a case-insensitive
// glob over the whole object path/name (* spans path separators); any other
// pattern is a case-insensitive substring match. The rule engine applies the
// list to processes, files, autostart entries, accounts and webshells.
func LoadIgnore(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(out) >= 2000 {
			break
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

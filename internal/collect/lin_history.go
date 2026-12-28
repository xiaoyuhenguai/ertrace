//go:build linux

package collect

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var reZshHistory = regexp.MustCompile(`^: \d+:\d+;\d*`)

// historyFiles are the per-user command histories worth reading, by name.
var historyFiles = []string{".bash_history", ".zsh_history", ".sh_history", ".ash_history", ".bash_eternal_history",
	".python_history", ".mysql_history", ".psql_history", ".rediscli_history", ".sqlite_history", ".node_repl_history"}

// CollectHistory reads the tail of every user's command history: what an
// attacker typed, in the attacker's own words. The tail of each file is kept
// in the package, next to the lines the rule engine flagged.
func CollectHistory(c *Ctx) (*Result, error) {
	h := &Histories{}
	var fs []Finding
	var homes []string
	if c.Opts.Privileged {
		homes = append(homes, "/root")
	}
	if hs, _ := filepath.Glob("/home/*"); len(hs) > 0 {
		homes = append(homes, hs...)
	}
	denied := 0
	for _, home := range homes {
		for _, name := range historyFiles {
			if c.Err() != nil {
				break
			}
			path := home + "/" + name
			if !fileExists(path) {
				continue
			}
			item := History{User: filepath.Base(home), Source: strings.TrimPrefix(name, "."), Path: path}
			_, _, err := TailLines(c, path, 1<<20, func(line []byte) error {
				s := strings.TrimSpace(string(line))
				if strings.HasPrefix(s, ": ") { // zsh extended history: ": 1700000000:0;command"
					if i := strings.IndexByte(s, ';'); i >= 0 && reZshHistory.MatchString(s[:i]) {
						s = strings.TrimSpace(s[i+1:])
					}
				}
				if s == "" {
					return nil
				}
				s = Redact(s) // passwords typed on the command line stay in the package only
				item.Lines++
				item.Entries = append(item.Entries, Clip(s, 300))
				if len(item.Entries) > 40 {
					item.Entries = item.Entries[1:]
				}
				// A single weak indicator (an admin enabling a service) is not
				// worth a line; only hostile ones are kept.
				if HostileCommand(s) && len(item.Suspicious) < 60 {
					item.Suspicious = append(item.Suspicious, Clip(s, 300))
				}
				return nil
			})
			if err != nil {
				if os.IsPermission(err) {
					denied++
				} else if !os.IsNotExist(err) {
					c.Skip("命令历史 "+path, ErrText(err))
				}
				continue
			}
			if item.Lines == 0 {
				continue
			}
			dst := filepath.Join(c.Root, "logs", "history", item.User+"_"+item.Source)
			if _, _, err := SaveTail(c, path, dst, 2<<20); err != nil && !os.IsNotExist(err) {
				c.Skip("命令历史副本 "+path, ErrText(err))
			}
			h.Items = append(h.Items, item)
			if len(item.Suspicious) == 0 {
				continue
			}
			best := 0
			for _, s := range item.Suspicious {
				if _, score := ShellRisk(s); score > best {
					best = score
				}
			}
			sev := SevMedium
			if best >= 40 {
				sev = SevHigh
			}
			shown := item.Suspicious[:min(5, len(item.Suspicious))]
			fs = append(fs, Finding{Module: "history", Category: CatExecution, Title: "命令历史中有攻击者常用的命令",
				Detail: Clip(strings.Join(shown, " ⏎ "), 900), Severity: sev, Confidence: ConfMedium, Score: best,
				Subjects: []string{"user:" + item.User, path}, Evidence: "来源 " + path + "，共 " + strconv.Itoa(len(item.Suspicious)) + " 条可疑"})
		}
	}
	if denied > 0 {
		c.Skip("命令历史", "权限不足，无法读取其他用户的命令历史（建议以 root 运行）")
	}
	return ModuleResult("history", "history.json", h, fs), nil
}

//go:build windows

package collect

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Command history: what people typed. PowerShell keeps it on disk per user;
// for cmd and the Run box only the registry's most-recently-used lists exist.
func CollectHistory(c *Ctx) (*Result, error) {
	out := &Histories{}
	profiles := append([]string{SystemRoot() + `\System32\config\systemprofile`}, UserProfiles()...)
	for _, prof := range profiles {
		user := filepath.Base(prof)
		for _, rel := range []string{
			`AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt`,
			`AppData\Roaming\Microsoft\PowerShell\PSReadLine\ConsoleHost_history.txt`,
		} {
			path := filepath.Join(prof, filepath.FromSlash(rel))
			h := History{User: user, Source: "psreadline", Path: path}
			recent := make([]string, 0, 40)
			_, _, err := TailLines(c, path, 512<<10, func(line []byte) error {
				cmd := strings.TrimSpace(Redact(string(line)))
				if cmd == "" {
					return nil
				}
				h.Lines++
				if recent = append(recent, Clip(cmd, 300)); len(recent) > 40 {
					recent = recent[1:]
				}
				if hits, sc := ScriptRisk(cmd); sc >= 30 && len(h.Suspicious) < 80 {
					h.Suspicious = append(h.Suspicious, "["+strings.Join(hits, ",")+"] "+Clip(cmd, 400))
				}
				return nil
			})
			if err != nil || h.Lines == 0 {
				continue
			}
			h.Entries = recent
			// The tail itself goes into the package: context beats excerpts.
			SaveTail(c, path, filepath.Join(c.Root, "logs", "history", user+"-psreadline.txt"), 512<<10)
			out.Items = append(out.Items, h)
			break
		}
	}

	for _, root := range userRegRoots() {
		user := rootUser(root)
		for _, spec := range []struct{ key, source string }{
			{root + `\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`, "runmru"},
			{root + `\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`, "typedpaths"},
		} {
			k, err := openRegKey(spec.key)
			if err != nil {
				continue
			}
			h := History{User: user, Source: spec.source, Path: spec.key}
			for _, v := range k.Values(60) {
				if v.Name == "MRUList" || !v.IsText() {
					continue
				}
				cmd := strings.TrimSpace(strings.TrimSuffix(v.Str(), `\1`)) // RunMRU values end with "\1"
				if cmd == "" {
					continue
				}
				h.Lines++
				h.Entries = append(h.Entries, Clip(Redact(cmd), 300))
				if hits, sc := CmdRisk(cmd); sc >= 30 && len(h.Suspicious) < 40 {
					h.Suspicious = append(h.Suspicious, "["+strings.Join(hits, ",")+"] "+Clip(cmd, 400))
				}
			}
			k.Close()
			if h.Lines > 0 {
				out.Items = append(out.Items, h)
			}
		}
	}

	var findings []Finding
	for _, h := range out.Items {
		if len(h.Suspicious) == 0 {
			continue
		}
		sev := SevMedium
		if len(h.Suspicious) >= 3 {
			sev = SevHigh
		}
		findings = append(findings, Finding{Category: CatExecution, Severity: sev, Confidence: ConfLow,
			Title:  fmt.Sprintf("命令历史含攻击特征: %s (%s)", h.User, h.Source),
			Detail: Clip(strings.Join(h.Suspicious, " ; "), 1500), Subjects: []string{"history:" + h.Path}})
	}
	return ModuleResult("history", "history.json", out, findings), nil
}

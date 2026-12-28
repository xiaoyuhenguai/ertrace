package sigma

import (
	"os"
	"path/filepath"
	"testing"
)

const powershellRule = `
title: Suspicious PowerShell Encoded Command
id: 11111111-1111-1111-1111-111111111111
status: test
description: Detects powershell with an encoded command
level: high
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith:
            - '\powershell.exe'
            - '\pwsh.exe'
        CommandLine|contains:
            - 'EncodedCommand'
            - ' -enc '
    filter_main_legit:
        User: 'SYSTEM'
    condition: selection and not filter_main_legit
falsepositives:
    - Admin scripts
`

func TestProcessCreationRule(t *testing.T) {
	r, err := Parse([]byte(powershellRule))
	if err != nil {
		t.Fatal(err)
	}
	if r.Level != "high" || r.ID == "" || len(r.Tags) != 2 {
		t.Fatalf("metadata not parsed: %+v", r)
	}
	good := map[string]string{
		"Image":       `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		"CommandLine": `powershell.exe -NoP -EncodedCommand ZQBjAGgAbwA=`,
		"User":        `CORP\alice`,
	}
	if !r.Match(good) {
		t.Error("encoded powershell command should match")
	}
	system := map[string]string{
		"Image":       `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		"CommandLine": `powershell.exe -EncodedCommand ZQBjAGgAbwA=`,
		"User":        `SYSTEM`,
	}
	if r.Match(system) {
		t.Error("filter_main_legit should suppress the match")
	}
	other := map[string]string{
		"Image":       `C:\Windows\System32\cmd.exe`,
		"CommandLine": `cmd /c whoami`,
		"User":        `CORP\alice`,
	}
	if r.Match(other) {
		t.Error("cmd.exe should not match")
	}
}

func TestKeywordAndConditionOfSelections(t *testing.T) {
	rule := `
title: Pass The Hash Signal
level: medium
detection:
    selection_eid:
        EventID: 4625
    selection_kw:
        - 'Pass-the-hash'
    filter_anon:
        SubjectUserName: 'ANONYMOUS LOGON'
    condition: 1 of selection* and not filter_anon
`
	r, err := Parse([]byte(rule))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Match(map[string]string{"eventid": "4625", "SubjectUserName": `CORP\bob`}) {
		t.Error("EventID 4625 should match")
	}
	if !r.Match(map[string]string{"Message": "failed logon: PASS-THE-HASH attempt"}) {
		t.Error("keyword selection should match case-insensitively in any field")
	}
	if r.Match(map[string]string{"EventID": "4625", "SubjectUserName": "anonymous logon"}) {
		t.Error("filter_anon should suppress the match")
	}
	if r.Match(map[string]string{"EventID": "4624", "Message": "normal logon"}) {
		t.Error("unrelated event should not match")
	}
}

func TestLoadDirSkipsBrokenRules(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.yml", powershellRule)
	write("sub/b.yaml", `
title: Login From Admin
level: low
detection:
    sel:
        EventID: 4624
        User: Administrator
    condition: sel
`)
	write("broken.yml", "title: Missing detection\nlevel: high\n")
	write("notes.txt", "not a rule")
	rs, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rs.Len() != 2 {
		t.Fatalf("rules = %d, want 2; skipped=%v", rs.Len(), rs.Skipped)
	}
	if len(rs.Skipped) != 1 {
		t.Fatalf("skipped = %v, want 1 broken file", rs.Skipped)
	}
	hits := rs.Match(map[string]string{"EventID": "4624", "User": "administrator"})
	if len(hits) != 1 || hits[0].Title != "Login From Admin" {
		t.Fatalf("hits = %v", hits)
	}
}

func TestParseErrors(t *testing.T) {
	if _, err := Parse([]byte("title: No Detection\n")); err == nil {
		t.Error("rule without detection should fail")
	}
	if _, err := Parse([]byte("")); err == nil {
		t.Error("empty rule should fail")
	}
	if _, err := Parse([]byte("detection:\n    sel:\n        A: 1\n    condition: sel and\n")); err == nil {
		t.Error("bad condition should fail")
	}
}

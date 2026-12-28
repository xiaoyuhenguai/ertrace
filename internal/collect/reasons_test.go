package collect

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The Linux collectors cannot run where this test is written (a Windows
// machine), so they get the next best check: every trait name they emit must
// have a weight, or the rule engine would score it as zero without a word.
// The same scan covers the Windows collectors.
func TestEveryTraitNameHasAWeight(t *testing.T) {
	tables := map[string]map[string]Flag{"process": ProcFlags, "persist": PersistFlags, "files": FileReasons, "web": FileReasons, "accounts": AccountFlags}
	patterns := []*regexp.Regexp{
		// p.Flags = append(p.Flags, "x")  /  it.Reasons = []string{"x"}
		regexp.MustCompile(`\.(?:Flags|Reasons) = (?:append\(\w+\.(?:Flags|Reasons), |\[\]string\{)"([a-z_0-9]+)"`),
		// fl = append([]string{"x"}, …)  /  fl := []string{"x"}
		regexp.MustCompile(`append\(\[\]string\{"([a-z_0-9]+)"`),
		regexp.MustCompile(`:= \[\]string\{"([a-z_0-9]+)"`),
		// r = append(r, "x")  /  fl = append(fl, "x")
		regexp.MustCompile(`append\((?:fl|r|reasons), "([a-z_0-9]+)"\)`),
	}
	scratch := regexp.MustCompile(`flags\([^"\n]*"([a-z_0-9]+)"`) // w.flags(cmd, target, "cron_temp", recent)
	fileTable := func(name string) (string, bool) {
		for _, k := range []string{"process", "persist", "files", "web", "accounts"} {
			if strings.Contains(name, k) {
				return k, true
			}
		}
		return "", false
	}
	files, _ := filepath.Glob("*_*.go")
	checked := 0
	for _, file := range files {
		kind, ok := fileTable(file)
		if !ok || strings.HasSuffix(file, "_test.go") || !strings.HasPrefix(file, "lin_") && !strings.HasPrefix(file, "win_") {
			continue
		}
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		// Tags that describe without weighing: the engine shows them as text.
		descriptive := map[string]bool{"downloaded": true}
		check := func(name string) {
			if seen[name] || descriptive[name] {
				return
			}
			seen[name], checked = true, checked+1
			if _, ok := tables[kind][name]; !ok {
				t.Errorf("%s emits trait %q, which has no weight in the %s table", file, name, kind)
			}
		}
		for _, p := range patterns {
			for _, m := range p.FindAllStringSubmatch(string(b), -1) {
				check(m[1])
			}
		}
		if kind == "persist" {
			for _, m := range scratch.FindAllStringSubmatch(string(b), -1) {
				check(m[1])
			}
		}
	}
	// A scan that finds nothing proves nothing.
	if checked < 60 {
		t.Fatalf("only %d distinct trait uses were examined; the scan is missing the collectors", checked)
	}
}

// Each name the Linux collectors hand to the rule engine scored as intended.
func TestLinuxTraitWeights(t *testing.T) {
	cases := []struct {
		table   map[string]Flag
		name    string
		atLeast int
	}{
		{ProcFlags, "hidden_dir", 30}, {ProcFlags, "ld_preload_system", 20}, {ProcFlags, "ld_preload", 70},
		{ProcFlags, "kernel_thread_with_exe", 50}, {ProcFlags, "memfd", 55}, {ProcFlags, "system_name_wrong_path", 60},
		{PersistFlags, "cron_temp", 45}, {PersistFlags, "systemd_temp", 45}, {PersistFlags, "systemd_dropin", 25},
		{PersistFlags, "rc_download", 50}, {PersistFlags, "ssh_key_recent", 35}, {PersistFlags, "ssh_authorized_keys_odd", 60},
		{PersistFlags, "ld_preload_file", 70}, {PersistFlags, "ld_preload_system", 30}, {PersistFlags, "hijack", 55},
		{FileReasons, "suid_unknown", 50}, {FileReasons, "lookalike_command", 50}, {FileReasons, "hidden_system_dir", 30},
		{FileReasons, "world_writable", 40}, {FileReasons, "deleted_but_running", 50}, {FileReasons, "recent_system_binary", 45},
		{FileReasons, "script_in_temp", 10}, {FileReasons, "script_in_upload", 40}, {FileReasons, "webshell_signature", 65},
		{AccountFlags, "uid0_duplicate", 70}, {AccountFlags, "new_admin_account", 55}, {AccountFlags, "created_recent", 30},
		{AccountFlags, "valid_shell_system", 30}, {AccountFlags, "nopasswd_sudo", 20}, {AccountFlags, "password_not_required", 20},
	}
	for _, c := range cases {
		f, ok := c.table[c.name]
		if !ok || f.W < c.atLeast || f.Text == "" {
			t.Errorf("%s: %+v (found=%v), want weight >= %d", c.name, f, ok, c.atLeast)
		}
	}
	if flagScore(AccountFlags, []string{"created_recent", "new_admin_account"}) != 85 {
		t.Error("flagScore does not add up")
	}
	if flagScore(ProcFlags, []string{"not_a_trait"}) != 0 {
		t.Error("unknown traits must weigh nothing")
	}
	// A lone script in a temp directory is how most portable tools and
	// installers look; it must stay below the reporting threshold.
	if w := FileReasons["script_in_temp"].W; w >= 25 {
		t.Errorf("script_in_temp weight %d lets a lone temp-dir script reach the reporting threshold", w)
	}
}

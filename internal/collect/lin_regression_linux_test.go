//go:build linux

package collect

import (
	"os"
	"testing"
	"time"
)

// The Linux-only trap this file guards: the FileMode setuid bit lives in
// os.ModeSetuid, not in 06000 of Perm(). mode&06000 matched every 0600 /
// 0644 / 0750 file, which was 500+ false "非白名单 SUID 程序" reports.
func TestFileSetuidUsesModeBits(t *testing.T) {
	dir := t.TempDir()
	plain := dir + "/plain"
	if err := os.WriteFile(plain, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(plain)
	if err != nil {
		t.Fatal(err)
	}
	if fileSetuid(st.Mode()) {
		t.Errorf("a 0600 file counted as setuid")
	}
}

// authLineTime parses the timestamp even when the rest of the line is not a
// security event (a truncation is compared against the oldest line).
func TestAuthLineTime(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, loc)
	cases := map[string]int{
		"2026-12-26T11:49:54.088137-05:00 kali useradd[42208]: failed adding user": 11,
		"2026-12-26 11:49:54 kali useradd[1]: x":                                   11,
		"Dec 26 11:49:54 kali x: y":                                                11,
	}
	for line, hour := range cases {
		got, ok := authLineTime(line, loc, now)
		if !ok {
			t.Errorf("authLineTime(%q) = !ok", line)
			continue
		}
		if got.Hour() != hour {
			t.Errorf("authLineTime(%q) hour = %d, want %d", line, got.Hour(), hour)
		}
	}
	if _, ok := authLineTime("not a log line", loc, now); ok {
		t.Error("authLineTime accepted a line without a timestamp")
	}
}

// hasExternalArg finds an external IP among command-line tokens.
func TestHasExternalArg(t *testing.T) {
	for _, cmd := range []string{
		"ssh -o ProxyCommand=nc 45.153.240.11 4444 nobody@127.0.0.1",
		"nc 203.0.113.9 80", "python3 -c x 45.153.240.11:4444",
	} {
		if !hasExternalArg(cmd) {
			t.Errorf("hasExternalArg(%q) = false", cmd)
		}
	}
	for _, cmd := range []string{"sshd: /usr/sbin/sshd -D", "python3 app.py 192.168.22.129", "/usr/bin/sleep 300"} {
		if hasExternalArg(cmd) {
			t.Errorf("hasExternalArg(%q) = true", cmd)
		}
	}
}

// reTunnelCmd matches the shape of socat bridging and ssh forwarding.
func TestReTunnelCmd(t *testing.T) {
	yes := []string{
		"socat TCP-LISTEN:8888,reuseaddr,fork TCP:45.153.240.11:4444",
		"ssh -o StrictHostKeyChecking=no -N -L 127.0.0.1:9999:127.0.0.1:22 root@127.0.0.1",
		"ssh -o ProxyCommand='nc 45.153.240.11 4444' nobody@127.0.0.1",
	}
	for _, c := range yes {
		if !reTunnelCmd.MatchString(c) {
			t.Errorf("reTunnelCmd missed %q", c)
		}
	}
	for _, c := range []string{"ssh root@192.168.1.1", "sshd: /usr/sbin/sshd -D [listener]", "socat -h"} {
		if reTunnelCmd.MatchString(c) {
			t.Errorf("reTunnelCmd matched %q", c)
		}
	}
}

// The key-file owner name: a shared absolute AuthorizedKeysFile has no user.
func TestKeyFileOwner(t *testing.T) {
	if got := keyFileOwner("root"); got != "root authorized_keys" {
		t.Errorf("keyFileOwner(root) = %q", got)
	}
	if got := keyFileOwner(""); got != "authorized_keys" {
		t.Errorf("keyFileOwner(\"\") = %q", got)
	}
}

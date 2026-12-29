# Changelog

## 0.2.2 (2026-12-29)

### Fixed — 全链路回归与 Windows 真实包审计
- `windows network`: TCP/UDP tables were read with the wrong row class and
  struct sizes (OWNER_PID table read as a 56/64-byte OWNER_MODULE row), so
  addresses, ports and states came out garbled; now uses `TCP_TABLE_OWNER_PID_ALL`
  / `UDP_TABLE_OWNER_PID` with the exact 24/12-byte row layouts. `tcpState`
  mapping was also off by one (LISTEN=2 was reported as syn_sent); aligned to
  the Win32 `MIB_TCP_STATE` enum.
- `windows accounts`: `UF_ACCOUNTDISABLE` was `0x0001` (`UF_SCRIPT`, set on
  every normal account) causing `enabled` to be false everywhere; corrected to
  `0x0002`.
- `windows persistence/analy`: Winlogon `SpecialAccounts\UserList` entries
  were always scored as `hijack` (55), flagging legitimate sandbox helper
  accounts. `hidden_account` is now a weak 15-point flag and only gains the
  `hijack` weight when the account is a local administrator.
- `linux persistence`: cron entries pointing at scripts under web roots
  (`/var/www`, nginx/apache docroots) are now flagged (`cron_webroot`, 35).
- `linux events`: the main `auth.log` dropped-event count was excluded from
  `sources[].dropped`; now included.
- `linux web`: raw access-log tails are now copied to `logs/web/` (2 MB per
  file, up to 8 logs) as the README already promised.

## 0.2.1 (2026-12-27)

### Fixed — Linux field-test findings
- `network`: listener index could address the connections slice — a panic on
  any host with more listeners than connections.
- `files`: setuid was tested as `mode&06000` on Go's `FileMode` (setuid is
  `os.ModeSetuid`), flagging every 0600/0644/0750 file; package-installed
  setuid programs are no longer called unknown; merged-usr duplicate walks
  removed; root dot-directories, hidden subdirectories of scratch trees and
  recent scripts in system directories are scanned; `/usr/lib/debug` is no
  longer a hidden directory.
- `persistence`: a bare command name (systemd `ExecStart=systemd-tmpfiles`) is
  no longer "a hidden path"; distribution drop-ins only show up when something
  is off; an absolute `AuthorizedKeysFile` is reported once, not once per user;
  duplicate kind+name entries carry their location.
- `events`: pre-auth disconnects (and web requests) no longer count as failed
  logins — the responder's own SSH session looked like brute force; high
  severity records now enter the timeline; login logs that vanished (wtmp,
  btmp) or were truncated (auth.log vs journald) are reported; useradd's
  shell field no longer keeps its trailing comma.
- `kernel`: the `[bpf]` pseudo-module from /proc/kallsyms is not a hidden
  module.
- `accounts`: shadow password field parsed at the right colon (empty-password
  accounts were never reported); chattr +i on account files, PAM tampering
  and multiple UID 0 accounts are reported.
- `processes`/scoring: tunnel command lines (socat bridge, ssh -L/-R/-D,
  ProxyCommand) and external-IP arguments score; systemd-logind sessions from
  the responder's SSH address are marked `self`.
- `analy`: IP first/last time no longer collapses to Last; brute-force →
  success story reaches the timeline; IOC hits count as strong evidence and
  lift the verdict; a source address above threshold is no longer summarised
  as "nothing found".

## 0.2.0 (2026-12-26)

### Added
- Timeline export: every evidence package now contains `timeline.csv`
  (UTF-8 with BOM, sorted by time, columns: time, severity, kind, source, ip,
  user, message).
- Collector selection: `-collectors` runs only the named modules and
  `-profile quick|full` picks a preset. The manifest records which modules ran.
- Sigma rule engine: `-sigma dir` loads `.yml` / `.yaml` rules and matches them
  against collected events, running processes and command histories. Supports
  field modifiers (`contains`, `startswith`, `endswith`, `all`, `re`, `cased`),
  wildcards, keyword selections and `and` / `or` / `not` / `1 of ...` conditions.
- Native EVTX reader: new dependency-free `internal/evtx` package decodes real
  `.evtx` files directly (`-evtx-native`), without calling `wevtutil`.
- Ignore list: `-ignore file` suppresses matching processes, files, autostart
  entries, accounts and webshells; suppressed hits are listed in the report.
- Project files: MIT `LICENSE`, this changelog, GitHub Actions CI workflow.

### Changed
- False-positive calibration: single weak signals no longer reach medium
  severity on their own, trusted signatures discount weak flags, and the
  verdict is capped when evidence confidence is low.
- High-severity Sigma hits now contribute to the risk verdict.

## 0.1.0

- Initial release: offline Windows/Linux collection, rule engine, AI report
  command (`report`), evidence packaging with manifest and SHA256.

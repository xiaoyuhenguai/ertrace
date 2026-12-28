package collect

import (
	"regexp"
	"strconv"
	"strings"
)

// indicator is one weighted regular expression used to score free text
// (command lines, script blocks, shell history) for attacker behaviour.
type indicator struct {
	re   *regexp.Regexp
	name string
	w    int
}

func scoreText(text string, rules []indicator) (hits []string, score int) {
	if strings.TrimSpace(text) == "" {
		return nil, 0
	}
	for _, r := range rules {
		if r.re.MatchString(text) {
			hits = append(hits, r.name)
			score += r.w
		}
	}
	return hits, score
}

var psIndicators = []indicator{
	{regexp.MustCompile(`(?i)-enc(odedcommand)?\b`), "encoded_command", 30},
	{regexp.MustCompile(`(?i)frombase64string`), "base64_decode", 25},
	{regexp.MustCompile(`(?i)\b(iex|invoke-expression)\b`), "iex", 15},
	{regexp.MustCompile(`(?i)(downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|start-bitstransfer)`), "download", 25},
	{regexp.MustCompile(`(?i)(-w|-windowstyle)\s+hidden`), "hidden_window", 30},
	{regexp.MustCompile(`(?i)(-ep\s+bypass|-executionpolicy\s+bypass|set-executionpolicy)`), "policy_bypass", 20},
	{regexp.MustCompile(`(?i)(add-type|definepinvoke|reflection\.emit)`), "inline_csharp", 20},
	{regexp.MustCompile(`(?i)(virtualalloc|createremotethread|writeprocessmemory|queueuserapc|setwindowshookex)`), "memory_injection", 40},
	{regexp.MustCompile(`(?i)(vssadmin\s+delete|shadowcopy\s+delete|bcdedit|wbadmin\s+delete)`), "backup_destruction", 35},
	{regexp.MustCompile(`(?i)net\s+(user\s+\S+\s+\S+\s+/add|localgroup\s+\S+\s+\S+\s+/add)`), "account_create", 40},
	{regexp.MustCompile(`(?i)(schtasks\s+/create|currentversion\\run|new-service|sc(\.exe)?\s+create)`), "persistence", 35},
	{regexp.MustCompile(`(?i)(amsiinitfailed|amsi\.dll)`), "amsi_bypass", 40},
	{regexp.MustCompile(`(?i)(nishang|empire|meterpreter|cobalt\s*strike|powerfun|powercat|invoke-shellcode|invokedllinjection|sharphound|powerup|powerview|invoke-obfuscation|sharpsocks|dnscat)`), "offensive_tool", 45},
	{regexp.MustCompile(`(?i)(whoami|hostname|ipconfig|nltest|systeminfo|quser|net\s+group|tasklist|netstat)\b`), "discovery", 10},
	{regexp.MustCompile(`(?i)https?://`), "url", 5},
	{regexp.MustCompile(`(?i)(mshta\s|rundll32\s+\S+,dllregisterserver|regsvr32\s+/s\s+/n\s+/i:|certutil\s+-urlcache|bitsadmin\s+/transfer)`), "lolbin_download", 30},
}

// credIndicators are the credential-dump patterns. On a command line they are
// matched against the arguments only: lsass.exe as the image of a system
// service, or a crash handler's "format=minidump" flag, is not an attack.
var credIndicators = []indicator{
	{regexp.MustCompile(`(?i)(invoke-mimikatz|sekurlsa|comsvcs\.dll|nanodump|mimidrv|mirrordump|lsass\.dmp)`), "credential_dumping", 40},
	{regexp.MustCompile(`(?i)((procdump|lsass).{0,80}(lsass|-ma\b|dump))|(dump.{0,60}lsass)|(minidump.{0,60}lsass)`), "credential_dumping", 35},
	{regexp.MustCompile(`(?i)\b(lsass|minidump|procdump|dumpert)\b`), "lsass_reference", 12},
}

var cmdIndicators = append([]indicator{
	{regexp.MustCompile(`(?i)(comspec|cmd\.exe)"?\s+/c`), "cmd_spawn", 8},
	{regexp.MustCompile(`(?i)(curl|wget)\b[^|\n]*\|\s*(cmd|powershell|wscript|mshta)`), "download_exec", 40},
}, psIndicators...)

// splitProgram separates a command line's program from its arguments.
func splitProgram(s string) (prog, args string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	if s[0] == '"' {
		if i := strings.IndexByte(s[1:], '"'); i >= 0 {
			return s[1 : i+1], strings.TrimSpace(s[i+2:])
		}
	}
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i], strings.TrimSpace(s[i+1:])
	}
	return s, ""
}

// CmdRisk scores a Windows command line or autostart command.
func CmdRisk(s string) ([]string, int) {
	hits, score := scoreText(s, cmdIndicators)
	if prog, args := splitProgram(s); prog != "" && args != "" {
		h2, s2 := scoreText(args, credIndicators)
		hits, score = append(hits, h2...), score+s2
	}
	return hits, score
}

// ScriptRisk scores PowerShell script block text.
func ScriptRisk(s string) ([]string, int) {
	return scoreText(s, append(append([]indicator{}, psIndicators...), credIndicators...))
}

// shellIndicators score shell text (history files, cron lines, start-up
// scripts). A single indicator at 40 or above is enough to call a command
// hostile; the weaker ones describe what may well be administration.
var shellIndicators = []indicator{
	{regexp.MustCompile(`(?i)(curl|wget)\b[^|\n]*\|\s*(ba|z|da)?sh\b`), "download_exec", 40},
	{regexp.MustCompile(`(?i)base64\s+(-d|--decode|-D)`), "base64_decode", 25},
	{regexp.MustCompile(`/dev/(tcp|udp)/`), "reverse_shell_devtcp", 45},
	{regexp.MustCompile(`(?i)\bnc\b\s.*\s-[a-uw-z]*e`), "netcat_exec", 40},
	{regexp.MustCompile(`(?i)(\bncat\b.*--exec|\bsocat\b.*exec:|\bnc\b.*-c)`), "socket_exec", 40},
	// Port forwarding as a tunnel: socat bridging a port, ssh -L/-R/-D, a
	// ProxyCommand pointing at another host.
	{regexp.MustCompile(`(?i)\bsocat\b[^\n]*\bTCP(4|6)?-LISTEN:[^\n]*\bTCP(4|6)?:[^\s]+`), "port_forward", 25},
	{regexp.MustCompile(`(?i)\bssh\b[^\n]*\s-[LRD]\s?\S+`), "ssh_tunnel", 25},
	{regexp.MustCompile(`(?i)\bssh\b[^\n]*\bProxyCommand\b`), "ssh_proxy_command", 30},
	{regexp.MustCompile(`(?i)\bssh\b[^\n]*\s-N\b`), "ssh_port_forward_only", 20},
	{regexp.MustCompile(`(?i)(bash\s+-i\s*&|setsid\s+(?:/[\w./-]+/)?(?:ba|z|da)?sh\b|nohup\s+\S+\s*&\s*$)`), "detached_shell", 25},
	{regexp.MustCompile(`(?i)\b(frpc|frps|ngrok|chisel|revsocks|gost|earthworm|termite|regeorg|neoreg|suo5)\b`), "tunnel_tool", 45},
	{regexp.MustCompile(`(?i)(xmrig|minerd|stratum\+tcp|cpuminer|t-rex|nbminer|ethermine|nicehash|moneroocean|hashvault|kdevtmpfsi|kinsing)`), "cryptomining", 50},
	{regexp.MustCompile(`(?i)(\bmasscan\b|\bzmap\b|\bhydra\b|\bmedusa\b|\bsqlmap\b|nmap\s+-s[ST])`), "attack_tool", 40},
	{regexp.MustCompile(`(?i)(useradd|adduser)\s`), "account_create", 35},
	{regexp.MustCompile(`(?i)(\busermod\s+(?:-\S+\s+)*-\w*G\w*\s+(?:\S+\s+)*\S*(sudo|wheel|docker|adm)\b|\bgpasswd\s+-a\s+\S+\s+(sudo|wheel)\b|\badduser\s+\S+\s+(sudo|wheel)\b)`), "admin_group_add", 45},
	{regexp.MustCompile(`(?i)(history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|set\s+\+o\s+history|HISTSIZE=["']?0|HISTFILESIZE=["']?0|shred\s|rm\s+-rf\s+/var/log|crontab\s+-r\b)`), "anti_forensics", 40},
	{regexp.MustCompile(`(?i)chattr\s+\+i[^\n|;&]*(/etc/(passwd|shadow|sudoers|sudoers\.d|group|gshadow|hosts|fstab)|authorized_keys)`), "immutable_account_file", 45},
	{regexp.MustCompile(`(?i)chattr\s+\+i`), "immutable_file", 35},
	// Writing an authorized key, or copying one about, is the attack; reading
	// one's own key is what every administrator has in the history.
	{regexp.MustCompile(`(?i)((>>|\btee\b\s+(?:-a\s+)?)[^\n|;&]*(authorized_keys|id_rsa|id_ed25519|id_ecdsa)|\b(cp|mv|install)\s[^\n|;&]*authorized_keys)`), "ssh_key_write", 45},
	{regexp.MustCompile(`(?i)(authorized_keys|\.ssh/)`), "ssh_key_tamper", 30},
	{regexp.MustCompile(`(?i)(crontab\s+-e|rc\.local|systemctl\s+(enable|disable|stop|mask)|/etc/systemd/system|/etc/init\.d|ld\.so\.preload)`), "persistence", 30},
	{regexp.MustCompile(`(?i)(iptables\s+-F|ufw\s+disable|setenforce\s+0|systemctl\s+(stop|disable)\s+(apparmor|auditd|rsyslog|aliyun|aegis|YDService|cloudmonitor))`), "defense_disable", 35},
	{regexp.MustCompile(`(?i)chmod\s+([0-7]*7|\+x)[^\n]*\s(/tmp|/dev/shm|/var/tmp|/\.)`), "temp_exec", 30},
	{regexp.MustCompile(`(/dev/shm/\S+|/tmp/\.\S+|/var/tmp/\.\S+)`), "hidden_temp_path", 20},
	{regexp.MustCompile(`(?i)\b(passwd|chpasswd|usermod)\s`), "account_change", 10},
	{regexp.MustCompile(`(?i)(sshpass|python.*-c\s+['"]?(import\s+os|exec|__import__)|perl\s+-e|ruby\s+-e)`), "inline_interpreter", 15},
	{regexp.MustCompile(`(?i)\b(tcpdump|iftop|nethogs|netstat|ss\s+-[a-z]*p)\b`), "discovery", 5},
	{regexp.MustCompile(`(?i)(export\s+PATH=.*(:\.|/tmp|/dev/shm)|LD_PRELOAD=)`), "env_hijack", 40},
	{regexp.MustCompile(`(?i)(\bhide\b.*proc|mount\s+-o\s+bind\s+/proc)`), "rootkit_hint", 30},
}

// ShellRisk scores shell commands (history files, cron lines, rc files).
func ShellRisk(s string) ([]string, int) { return scoreText(s, shellIndicators) }

// HostileCommand reports whether one shell command is hostile on its own: a
// strong indicator, or chmod on something in the scratch tree, which no
// administration has a reason to do.
func HostileCommand(s string) bool {
	hits, score := ShellRisk(s)
	if score >= 40 {
		return true
	}
	for _, h := range hits {
		if h == "temp_exec" {
			return true
		}
	}
	return false
}

// WriteAccessMask reports whether a 5145 access mask includes write/delete rights.
func WriteAccessMask(mask string) bool {
	m := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(mask)), "0x")
	v, err := strconv.ParseUint(m, 16, 32)
	if err != nil {
		return strings.Contains(strings.ToLower(mask), "write") || strings.Contains(strings.ToLower(mask), "delete")
	}
	const writeBits = 0x2 | 0x4 | 0x20 | 0x100 | 0x400 | 0x10000 | 0x100000 | 0x1000000
	return v&writeBits != 0
}

package collect

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Combined/Common Log Format: ip ident user [time] "request" status size "referer" "ua"
var reWebCommon = regexp.MustCompile(`^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([^"]*)"\s+(\d{3})\s+(\d+|-)(?:\s+"([^"]*)"\s+"([^"]*)")?`)

const webTimeLayout = "02/Jan/2006:15:04:05 -0700"

var (
	// reWebShellParam matches a parameter whose value is a bare command
	// (ending at the next & or the end of the URI). Single generic words such
	// as id or dir are left out: search queries like ?lang=id drown the signal.
	reWebShellParam = regexp.MustCompile(`[?&][^=]*=(?:whoami|uname|pwd|echo|bash|zsh|python|perl|wget|curl)(?:&|$)|[?&][^=]*=(?:ls|chmod|kill|sleep|rm)%20|=[^&]*\bcat%20/`)
	reWebShellName  = regexp.MustCompile(`(?i)(webshell|backdoor|shell[._-]?\d|c99\.|r57\.|wso\.php|b374k|alfa?shell|simba\.php|ghost\.php|p0wny|cmd\.php|shell\.php|hack\.php|t00ls| securityagent)`)
	// /console/ is left out: application consoles are ordinary internal paths.
	reWebScanPath  = regexp.MustCompile(`(?i)(phpmyadmin|/pma/|adminer|wp-login|xmlrpc\.php|\.git/|\.svn/|\.aws/|\.ds_store|actuator|/solr/|jmx-console|/manager/html|swagger|druid/|struts|thinkphp|cgi-bin/|vendor/phpunit|eval-stdin|vendor/laravel|wp-json/wp/v2/users|/?etc/passwd|/proc/self/)`)
	reWebSensitive = regexp.MustCompile(`(?i)(\.sql($|\?)|\.bak($|/|\?)|\.old($|\?)|\.tar\.gz|\.tgz|\.zip($|\?)|\.rar|\.7z|\.dump|\.conf($|\?)|\.pem($|\?)|\.key($|\?)|\.idea/|composer\.(json|lock)|backup[-_.])`)
	reWebInject    = regexp.MustCompile(`(?i)(%27|%22|\x27|\x22)?\s*(union\s+(all\s+)?select|waitfor%20delay|sleep\(|benchmark\(|\bload_file|into%20(outfile|dumpfile)|%24%7b|jndi:(ldap|rmi|dns)|\.\./\.\./\.\./|%2e%2e%2f%2e%2e)`)
	reWebToolUA    = regexp.MustCompile(`(?i)(sqlmap|nikto|nmap|nessus|masscan|acunetix|netsparker|dirbuster|dirsearch|gobuster|wfuzz|ffuf|whatweb|wpscan|zgrab|hydra|burp|nuclei|xray|awvs|appscan|openvas|metasploit)`)
	reWebPHP       = regexp.MustCompile(`\.php($|\?)`)
)

// ClassifyRequest names the reason a web request is suspicious; "" means benign.
func ClassifyRequest(uri, method, ua string) string {
	lu := strings.ToLower(uri)
	for _, p := range []string{";wget", ";curl", "&&wget", "&&curl", "whoami", "/etc/passwd", "/etc/shadow",
		"uname -", "base64_decode", "eval(", "assert(", "system(", "passthru(", "shell_exec", "php://input",
		"data:text", "%0a+", "${", "%24%7b", "jndi:", "../../", "%2e%2e%2f%2e%2e", "cat%20/"} {
		if strings.Contains(lu, p) {
			return "cmd_exec"
		}
	}
	switch {
	case reWebShellParam.MatchString(lu):
		return "webshell_param"
	case reWebShellName.MatchString(lu):
		return "shell_name"
	case reWebInject.MatchString(lu):
		return "injection"
	case reWebScanPath.MatchString(lu):
		return "scan_probe"
	case reWebSensitive.MatchString(lu):
		return "sensitive_file"
	case reWebToolUA.MatchString(strings.ToLower(ua)):
		return "exploit_tool"
	case strings.EqualFold(method, "post") && reWebPHP.MatchString(lu):
		return "php_post"
	}
	return ""
}

// ParseWebRequest parses one access-log line (combined or common format).
// It returns nil for lines it cannot read.
func ParseWebRequest(line string, loc *time.Location) *WebReq {
	m := reWebCommon.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	t, err := time.ParseInLocation(webTimeLayout, m[2], loc)
	if err != nil {
		return nil
	}
	ip := NormalizeIP(m[1])
	if ParseIP(ip) == nil {
		return nil
	}
	r := &WebReq{T: t, IP: ip, URI: Clip(m[3], 1000), UA: Clip(m[7], 200)}
	if n, err := strconv.Atoi(m[4]); err == nil {
		r.Status = n
	}
	if m[5] != "-" {
		r.Size, _ = strconv.ParseInt(m[5], 10, 64)
	}
	parts := strings.Fields(m[3])
	switch {
	case len(parts) >= 2:
		r.Method = strings.ToUpper(parts[0])
		r.URI = parts[1]
	case len(parts) == 1 && parts[0] != "":
		r.Method, r.URI = "GET", parts[0]
	}
	if r.Method == "-" && m[3] == "" {
		return nil
	}
	r.Why = ClassifyRequest(r.URI, r.Method, r.UA)
	return r
}

package collect

import (
	"regexp"
	"strings"
)

// Redact masks credentials that commonly leak into command lines and URLs.
// It is applied only to text sent to the online model and printed to the
// console; the local evidence package keeps the original bytes.
func Redact(s string) string {
	for _, r := range redactRules {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

type redactRule struct {
	re   *regexp.Regexp
	repl string
}

var redactRules = []redactRule{
	{regexp.MustCompile(`(?i)\b(password|passwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential)s?(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s;,&|"]+)`), "$1$2***"},
	{regexp.MustCompile(`(?i)(-pwd|-password|-passwd|/p)\s+[^\s]+`), "$1 ***"},
	{regexp.MustCompile(`(?i)(mysql(?:dump|admin|slap)?\b[^|;&\n]*?\s-p)[^\s\-][^\s]*`), "$1***"},
	{regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}`), "$1 ***"},
	{regexp.MustCompile(`(?i)(x-auth-token|x-api-key|cookie|set-cookie)(:\s*)[^\s]+`), "$1$2***"},
	{regexp.MustCompile(`(?i)(https?://)[^/\s:@]+:[^/\s@]+@`), "$1***:***@"},
	{regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), "$1***"},
	{regexp.MustCompile(`\b(sk)[-_][A-Za-z0-9]{20,}\b`), "$1-***"},
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), "-----BEGIN PRIVATE KEY-----"},
}

// TrimSpaceJoin joins non-empty parts with a single space.
func TrimSpaceJoin(parts ...string) string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, " ")
}

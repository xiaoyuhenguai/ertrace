//go:build linux

package collect

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// webLogGlobs cover nginx, Apache, httpd, lighttpd, Caddy, Tomcat, Traefik,
// OpenResty and the directories 宝塔 (BT panel) writes to.
var webLogGlobs = []string{
	"/var/log/nginx/*access*.log", "/usr/local/nginx/logs/*access*.log", "/opt/nginx/logs/*access*.log",
	"/var/log/openresty/*access*.log", "/var/log/httpd/access_log", "/var/log/httpd/*access*.log",
	"/var/log/apache2/access.log", "/var/log/apache2/*access*.log", "/var/log/lighttpd/access.log",
	"/var/log/caddy/access.log", "/var/log/traefik/access.log", "/www/wwwlogs/*.log", "/home/wwwlogs/*.log",
	"/var/log/tomcat*/localhost_access_log*.txt", "/usr/local/tomcat*/logs/localhost_access_log*.txt",
	"/opt/tomcat*/logs/localhost_access_log*.txt", "/var/log/*/localhost_access_log*.txt",
}

var (
	reNginxRoot  = regexp.MustCompile(`(?m)^\s*(?:root|alias)\s+([^;\s]+)`)
	reApacheRoot = regexp.MustCompile(`(?m)^\s*DocumentRoot\s+"?([^"\s]+)"?`)
)

// webScriptExts are file types a web server executes.
var webScriptExts = map[string]bool{
	".php": true, ".phtml": true, ".pht": true, ".php3": true, ".php4": true, ".php5": true, ".php7": true, ".phps": true,
	".phar": true, ".jsp": true, ".jspx": true, ".jspa": true, ".jsw": true, ".jsv": true, ".jspf": true, ".jhtml": true,
	".asp": true, ".aspx": true, ".ashx": true, ".asmx": true, ".cer": true, ".asa": true, ".cdx": true, ".ascx": true,
	".cgi": true, ".pl": true, ".py": true, ".sh": true,
}

// uploadDirNames are the trees where user-uploaded material lands; a script
// in one of them is a shell until proven otherwise.
var uploadDirNames = map[string]bool{
	"upload": true, "uploads": true, "uploaded": true, "attachment": true, "attachments": true, "images": true, "img": true,
	"photo": true, "pic": true, "files": true, "download": true, "downloads": true, "media": true, "static": true, "assets": true,
}

// dataDirNames also hold generated files, and template engines put compiled
// PHP there; a script in one only counts when its content is suspicious too.
var dataDirNames = map[string]bool{"data": true, "cache": true, "tmp": true, "temp": true, "res": true, "resource": true}

var webConfigGlobs = []string{
	"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*", "/etc/nginx/sites-available/*",
	"/etc/httpd/conf/*.conf", "/etc/httpd/conf.d/*.conf", "/etc/httpd/sites-enabled/*", "/etc/apache2/apache2.conf",
	"/etc/apache2/sites-enabled/*", "/etc/apache2/conf-enabled/*.conf", "/usr/local/nginx/conf/nginx.conf",
	"/www/server/nginx/conf/nginx.conf", "/www/server/panel/vhost/nginx/*.conf", "/www/server/panel/vhost/apache/*.conf",
	"/opt/lampp/etc/httpd.conf", "/usr/local/lsws/conf/httpd_config.xml", "/etc/lighttpd/lighttpd.conf",
}

var defaultWebRoots = []string{"/var/www", "/usr/share/nginx/html", "/usr/local/nginx/html", "/opt/lampp/htdocs",
	"/www/wwwroot", "/home/wwwroot", "/var/www/html", "/srv/http", "/usr/share/httpd"}

var tomcatWebappGlobs = []string{"/var/lib/tomcat*/webapps", "/usr/share/tomcat*/webapps", "/opt/tomcat*/webapps",
	"/usr/local/tomcat*/webapps", "/var/lib/tomcat*/webapps.dist"}

// webWhyWeight ranks the kinds of suspicious request when only a sample fits.
var webWhyWeight = map[string]int{"cmd_exec": 5, "webshell_param": 5, "shell_name": 5, "injection": 4, "exploit_tool": 4,
	"scan_probe": 2, "sensitive_file": 2, "php_post": 1}

// webLogTailMB caps each access-log tail copied into logs/web/ as evidence;
// webLogTailsMax limits how many logs are copied so the package stays bounded.
const (
	webLogTailMB   = 2
	webLogTailsMax = 8
)

// CollectWeb reads the access logs of the web servers it can find and scores
// every script under the web roots for shell behaviour. Logs are streamed from
// their tails; a multi-gigabyte log costs no more memory than a small one.
// The webshell scan runs first, since a busy site's logs can spend the budget.
func CollectWeb(c *Ctx) (*Result, error) {
	res := &WebResult{}
	var fs []Finding
	roots := webRoots()
	shells, partial := scanWebshells(c, roots)
	res.Webshells, res.ScanPartial, res.ScanRoots = shells, partial, roots

	files := webLogFiles(c)

	type ipAgg struct {
		WebStat
		uris map[string]bool
	}
	byIP := map[string]*ipAgg{}
	var reqs []WebReq
	savedTails := 0
	for i, path := range files {
		if c.Err() != nil {
			c.Skip("Web 访问日志", "时间预算用尽，其余日志未读取")
			break
		}
		if i >= 40 {
			c.Skip("Web 访问日志", "日志文件超过 40 个，其余未读取")
			break
		}
		info := WebLogInfo{Path: path, Format: "common"}
		_, truncated, err := TailLines(c, path, int64(c.Opts.LogMB)<<20, func(line []byte) error {
			r := ParseWebRequest(string(line), time.Local)
			if r == nil {
				return nil
			}
			info.Lines++
			if info.First == nil {
				info.First = TimePtr(r.T)
			}
			info.Last = TimePtr(r.T)
			if r.UA != "" || strings.Count(string(line), `"`) >= 6 {
				info.Format = "combined"
			}
			if !c.InWindow(r.T) {
				return nil
			}
			a := byIP[r.IP]
			if a == nil {
				if len(byIP) >= 20000 {
					return nil
				}
				a = &ipAgg{WebStat: WebStat{IP: r.IP, First: r.T, Last: r.T}, uris: map[string]bool{}}
				byIP[r.IP] = a
			}
			a.Requests++
			if r.T.Before(a.First) {
				a.First = r.T
			}
			if r.T.After(a.Last) {
				a.Last = r.T
			}
			if a.Status == nil {
				a.Status, a.Methods = map[string]int{}, map[string]int{}
			}
			if len(a.Status) < 12 || a.Status[strconv.Itoa(r.Status)] > 0 {
				a.Status[strconv.Itoa(r.Status)]++
			}
			if len(a.Methods) < 8 || a.Methods[r.Method] > 0 {
				a.Methods[r.Method]++
			}
			a.UAs = AppendBounded(a.UAs, Clip(r.UA, 120), 4)
			if r.Why == "" {
				return nil
			}
			a.Suspicious++
			if w := webWhyWeight[r.Why]; w >= 2 {
				a.ScanScore = min(a.ScanScore+w, 300)
			}
			shellish := r.Why == "webshell_param" || r.Why == "shell_name" || r.Why == "cmd_exec" && webScriptExts[strings.ToLower(extOf(r.URI))]
			if shellish {
				a.ShellHits++
			}
			if !a.uris[r.URI] && len(a.URIs) < 6 {
				a.uris[r.URI] = true
				a.URIs = append(a.URIs, Clip(r.Method+" "+r.URI, 200))
			}
			if len(reqs) < 600 {
				reqs = append(reqs, *r)
			}
			return nil
		})
		if err != nil {
			if os.IsPermission(err) {
				c.Skip("Web 访问日志 "+path, "权限不足（建议以 root 运行）")
			} else if !os.IsNotExist(err) {
				c.Fail("Web 访问日志 "+path, err)
			}
			continue
		}
		info.Truncated = truncated
		if len(res.Logs) < 40 {
			res.Logs = append(res.Logs, info)
		}
		// Keep a bounded raw tail of the access log in the package as evidence.
		if savedTails < webLogTailsMax {
			dst := filepath.Join(c.Root, "logs", "web", evidenceName(path))
			if _, _, err := SaveTail(c, path, dst, webLogTailMB<<20); err != nil && !os.IsNotExist(err) {
				c.Skip("Web 访问日志副本 "+path, ErrText(err))
			} else {
				savedTails++
			}
		}
	}

	for _, a := range byIP {
		res.IPs = append(res.IPs, a.WebStat)
	}
	sort.SliceStable(res.IPs, func(i, j int) bool {
		si, sj := res.IPs[i].Suspicious*10+res.IPs[i].ScanScore, res.IPs[j].Suspicious*10+res.IPs[j].ScanScore
		return si > sj || si == sj && res.IPs[i].Requests > res.IPs[j].Requests
	})
	if len(res.IPs) > 400 {
		res.IPs = res.IPs[:400]
	}
	sort.SliceStable(reqs, func(i, j int) bool {
		si, sj := webWhyWeight[reqs[i].Why], webWhyWeight[reqs[j].Why]
		return si > sj || si == sj && reqs[i].T.After(reqs[j].T)
	})
	res.Requests = reqs[:min(len(reqs), 300)]

	for i := range res.Webshells {
		it := res.Webshells[i]
		if it.Score < WebshellCandidate || len(fs) >= 200 {
			continue
		}
		sev := SevMedium
		if it.Score >= 65 {
			sev = SevHigh
		}
		if it.Score >= 100 {
			sev = SevCritical
		}
		fs = append(fs, Finding{Module: "web", Category: CatPersistence, Title: "疑似 Webshell: " + filepath.Base(it.Path),
			Detail: Clip(strings.Join(it.Reasons, "; ")+"; sha256="+it.Hash, 500), Severity: sev, Confidence: ConfMedium,
			Score: it.Score, Time: it.Mtime, Subjects: []string{it.Path}})
	}
	return ModuleResult("web", "web.json", res, fs), nil
}

// extOf returns the extension of the path part of a URI.
func extOf(uri string) string {
	if i := strings.IndexAny(uri, "?;"); i >= 0 {
		uri = uri[:i]
	}
	return strings.ToLower(filepath.Ext(uri))
}

// webLogFiles lists the access logs to read: the ones the known patterns
// match, any the analyst pointed at with -log-dir, and for each of the newest
// few up to two rotated copies, so the window is covered across a rotation.
func webLogFiles(c *Ctx) []string {
	var files []string
	for _, pattern := range webLogGlobs {
		if names, _ := filepath.Glob(pattern); len(names) > 0 {
			files = append(files, names...)
		}
	}
	for _, dir := range c.Opts.ExtraLogDirs {
		_, _, _ = WalkTree(c, dir, WalkOpts{Depth: 3, MaxEntries: 20000}, func(path string, e os.DirEntry) error {
			n := strings.ToLower(e.Name())
			if !e.IsDir() && (strings.Contains(n, "access") || strings.Contains(n, "localhost_access")) && !strings.Contains(n, "error") {
				files = append(files, path)
			}
			return nil
		})
	}
	var kept []string
	for _, f := range Uniq(files, 0) {
		if st, err := os.Stat(f); err == nil && st.Mode().IsRegular() && !strings.Contains(strings.ToLower(f), "error") {
			kept = append(kept, f)
		}
	}
	sort.SliceStable(kept, func(i, j int) bool { return newerThan(kept[i], kept[j]) })
	kept = kept[:min(len(kept), 24)]
	var out []string
	for i, f := range kept {
		out = append(out, f)
		if i >= 8 {
			continue
		}
		out = append(out, rotations(f, 2)...)
	}
	return out
}

func newerThan(a, b string) bool {
	ta, tb := fileMtime(a), fileMtime(b)
	switch {
	case ta == nil:
		return false
	case tb == nil:
		return true
	}
	return ta.After(*tb)
}

// rotations returns up to n rotated copies of a log, newest first. Only plain
// and gzip copies are of use; bzip2, xz and zip cannot be streamed.
func rotations(base string, n int) []string {
	cands, _ := filepath.Glob(base + ".*")
	cands = append(cands, func() []string {
		d, _ := filepath.Glob(base + "-*")
		return d
	}()...)
	sort.SliceStable(cands, func(i, j int) bool { return newerThan(cands[i], cands[j]) })
	var out []string
	for _, cand := range cands {
		low := strings.ToLower(cand)
		if strings.Contains(low, "error") || !(strings.HasSuffix(low, ".gz") || allDigits(strings.TrimLeft(strings.TrimPrefix(low, strings.ToLower(base)), "._-"))) {
			continue
		}
		if st, err := os.Stat(cand); err == nil && st.Mode().IsRegular() {
			out = append(out, cand)
			if len(out) >= n {
				break
			}
		}
	}
	return out
}

// webRoots finds the document roots from the server configuration, falling
// back to the conventional directories. Tomcat's webapps count alongside:
// the usual shape is nginx in front of a Tomcat that has no root of its own.
func webRoots() []string {
	var roots []string
	for _, pattern := range webConfigGlobs {
		names, _ := filepath.Glob(pattern)
		for _, name := range names {
			text, err := ReadFileCap(name, 2<<20)
			if err != nil {
				continue
			}
			for _, re := range []*regexp.Regexp{reNginxRoot, reApacheRoot} {
				for _, m := range re.FindAllStringSubmatch(string(text), 20) {
					if root := m[1]; strings.HasPrefix(root, "/") && !strings.Contains(root, "$") {
						roots = append(roots, root)
					}
				}
			}
		}
	}
	for _, pattern := range tomcatWebappGlobs {
		if names, _ := filepath.Glob(pattern); len(names) > 0 {
			roots = append(roots, names...)
		}
	}
	if len(roots) == 0 {
		roots = append(roots, defaultWebRoots...)
	}
	var out []string
	for _, r := range Uniq(roots, 0) {
		if st, err := os.Stat(r); err == nil && st.IsDir() && !strings.HasPrefix(filepath.Base(r), ".") {
			out = append(out, r)
		}
		if len(out) >= 12 {
			break
		}
	}
	// A vhost may live under another vhost's root (a panel under /var/www/html).
	// Walking both would scan — and report — the same shell twice.
	var deduped []string
	for _, r := range out {
		nested := false
		for _, other := range out {
			if other != r && strings.HasPrefix(r, strings.TrimSuffix(other, "/")+"/") {
				nested = true
				break
			}
		}
		if !nested {
			deduped = append(deduped, r)
		}
	}
	return deduped
}

// inDirOf reports whether any directory of path is named in table.
func inDirOf(path string, table map[string]bool) (string, bool) {
	for _, seg := range strings.Split(strings.ToLower(path), "/") {
		if table[seg] {
			return seg, true
		}
	}
	return "", false
}

// scanWebshells reads every server-executable script under the given web roots
// and scores its content. The walk is bounded by time and by entry count.
func scanWebshells(c *Ctx, roots []string) ([]FileItem, bool) {
	scan, cancel := context.WithTimeout(c, time.Duration(c.Opts.ScanSeconds)*time.Second)
	defer cancel()
	var items []FileItem
	partial := false
	seen := 0
	for _, root := range roots {
		_, complete, _ := WalkTree(scan, root, WalkOpts{Depth: 14, MaxEntries: 150000}, func(path string, e os.DirEntry) error {
			if e.IsDir() || seen >= 120000 {
				return nil
			}
			if !webScriptExts[strings.ToLower(filepath.Ext(e.Name()))] {
				return nil
			}
			seen++
			info, err := e.Info()
			if err != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
				return nil
			}
			if it, ok := judgeScript(c, path, info); ok {
				items = append(items, it)
			}
			return nil
		})
		if !complete {
			partial = true
			if scan.Err() != nil {
				c.Skip("Webshell 扫描", "时间预算用尽，未扫描完 "+root+" 及其后的 Web 根目录")
			}
		}
		if scan.Err() != nil {
			break
		}
	}
	if seen >= 120000 {
		partial = true
		c.Skip("Webshell 扫描", "脚本文件超过 12 万个，其余未扫描")
	}
	if len(items) > 300 {
		partial = true
		items = items[:300]
	}
	return items, partial
}

// judgeScript scores one script; ok is false for ones with nothing to report.
func judgeScript(c *Ctx, path string, info os.FileInfo) (FileItem, bool) {
	head := readHead(path, 512<<10)
	why, score := WebshellScore(head)
	var reasons []string
	switch {
	case score >= WebshellCandidate:
		reasons = append(reasons, "webshell_signature")
	case score >= 25:
		reasons = append(reasons, "webshell_suspicious")
	}
	if reWebShellName.MatchString(strings.ToLower(path)) {
		reasons = append(reasons, "shell_name")
		score += 40
	}
	ctime, mtime := createTime(info), info.ModTime()
	_, inData := inDirOf(path, dataDirNames)
	if _, inUpload := inDirOf(path, uploadDirNames); inUpload && (score >= 25 || c.InWindow(ctime) || c.InWindow(mtime)) ||
		inData && score >= 25 {
		reasons = append(reasons, "script_in_upload")
	}
	if strings.HasPrefix(filepath.Base(path), ".") {
		reasons = append(reasons, "hidden_name")
	}
	total := max(score, flagScore(FileReasons, reasons))
	if len(reasons) == 0 || total < 25 {
		return FileItem{}, false
	}
	it := FileItem{Path: path, Size: info.Size(), Mtime: TimePtr(info.ModTime()), Ctime: TimePtr(ctime),
		Reasons: Uniq(append(append([]string{}, why...), reasons...), 8), Score: total}
	if score >= WebshellCandidate && info.Size() <= 10<<20 {
		it.Hash, _ = HashFile(path, 10<<20)
	}
	return it, true
}

// readHead returns the first max bytes of a file, whatever its total size.
func readHead(path string, max int64) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, max))
	return b
}

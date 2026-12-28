//go:build linux

package collect

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// maxProcesses caps the inventory; a host with more is not enumerable in
// bounded time and the gap is reported instead.
const maxProcesses = 20000

// CollectProcesses inventories /proc and compares it with the kernel's own
// view of which PIDs exist. Nothing is started: everything is read from procfs.
func CollectProcesses(c *Ctx) (*Result, error) {
	ps := &Processes{}
	names := uidNames()
	bt := bootTime()
	myUID := os.Getuid()
	privileged := c.Opts.Privileged
	hashes := map[string]string{}
	hashed := 0
	for i, pid := range procPIDs() {
		if i%64 == 0 && c.Err() != nil {
			c.Skip("进程列表", "超时，已保留超时前取得的进程")
			break
		}
		if len(ps.Items) >= maxProcesses {
			c.Skip("进程列表", "进程数超过上限 "+strconv.Itoa(maxProcesses))
			break
		}
		// Every thread has its own /proc directory; only the leader is kept,
		// or a 1000-thread JVM would be listed a thousand times.
		dir := procPath(pid, "")
		uid, threads, statusName, tgid := ParseProcStatus(string(procRead(dir+"status", 16384)))
		if tgid > 0 && tgid != pid {
			continue
		}
		stat, ok := ParseProcStat(string(procRead(dir+"stat", 8192)))
		if !ok || stat.State == 'Z' {
			continue // gone, or a zombie: no image, no command line, no sockets
		}
		p := Process{PID: pid, PPID: stat.PPID, Session: stat.Session, Threads: threads}
		p.Name = stat.Comm
		if p.Name == "" {
			p.Name = statusName
		}
		if uid >= 0 {
			if p.User = names[uid]; p.User == "" {
				p.User = "uid:" + strconv.Itoa(uid)
			}
		}
		if !bt.IsZero() && stat.StartTick > 0 {
			secs, frac := stat.StartTick/uint64(clockTicks), stat.StartTick%uint64(clockTicks)
			start := bt.Add(time.Duration(secs)*time.Second + time.Duration(frac)*time.Second/time.Duration(clockTicks))
			p.Start = &start
		}
		p.Exe = readLink(dir + "exe")
		p.Cwd = readLink(dir + "cwd")
		if b := procRead(dir+"cmdline", 32768); len(b) > 0 {
			p.Cmdline = strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
		}
		if cg := ParseCgroup(string(procRead(dir+"cgroup", 8192))); cg.Unit != "" || cg.Container != "" {
			p.Service, p.Container = cg.Unit, cg.Container
		}
		var env []byte
		if privileged || uid == myUID {
			env = procRead(dir+"environ", 65536)
		}
		p.Flags = tagLinuxProcess(&p, env)
		if len(p.Flags) > 0 {
			if _, score, _ := scoreFlags(ProcFlags, p.Flags); score >= 25 {
				// Processes sharing one image (an upgraded daemon's sessions)
				// hash the same bytes once: key the cache by the inode.
				key := ""
				if st, err := os.Stat(dir + "exe"); err == nil {
					if sys, ok2 := st.Sys().(*syscall.Stat_t); ok2 && sys != nil {
						key = strconv.FormatUint(sys.Dev, 10) + ":" + strconv.FormatUint(sys.Ino, 10)
					}
				}
				h, cached := hashes[key]
				if !cached && hashed < 200 && key != "" {
					h, _ = HashFile(dir+"exe", 200<<20) // /proc/<pid>/exe still opens a deleted image
					hashes[key], hashed = h, hashed+1
				}
				p.Hash = h
			}
		}
		ps.Items = append(ps.Items, p)
	}
	ps.Count = len(ps.Items)
	byID := make(map[int]*Process, len(ps.Items))
	for i := range ps.Items {
		byID[ps.Items[i].PID] = &ps.Items[i]
	}
	for i := range ps.Items {
		if par := byID[ps.Items[i].PPID]; par != nil {
			ps.Items[i].Parent = par.Name
		}
	}
	ps.Hidden = hiddenPIDs(c, byID)

	var fs []Finding
	for _, h := range ps.Hidden {
		fs = append(fs, Finding{Module: "processes", Category: CatDefenseEvasion, Title: "隐藏进程",
			Detail:   fmt.Sprintf("PID %d 被内核报告为存在，但 /proc 中没有对应目录", h.PID),
			Severity: SevCritical, Confidence: ConfHigh, Score: 100, Subjects: []string{"pid:" + strconv.Itoa(h.PID)}, Evidence: h.Note})
	}
	for i := range ps.Items {
		p := &ps.Items[i]
		for _, f := range p.Flags {
			if f != "ld_preload" && f != "memfd" {
				continue
			}
			sev, title, detail := SevHigh, "进程由 LD_PRELOAD 注入", "环境变量 LD_PRELOAD 指向 "+Clip(environValue(procRead(procPath(p.PID, "environ"), 65536), "LD_PRELOAD"), 200)
			if f == "memfd" {
				title, detail = "进程从匿名内存执行", "可执行文件位于 memfd（无磁盘文件）: "+Clip(p.Exe, 200)
			}
			fs = append(fs, Finding{Module: "processes", Category: CatDefenseEvasion, Title: title, Detail: detail,
				Severity: sev, Confidence: ConfHigh, Score: 70, Subjects: []string{"pid:" + strconv.Itoa(p.PID)}, Time: p.Start,
				Evidence: Clip("exe="+p.Exe+" cmd="+p.Cmdline+" user="+p.User, 400)})
		}
	}
	return ModuleResult("processes", "processes.json", ps, fs), nil
}

// scoreFlags adds up the weights of a list of trait names.
func scoreFlags(table map[string]Flag, names []string) ([]string, int, Confidence) {
	var reasons []string
	score, conf := 0, ConfLow
	for _, k := range names {
		f, ok := table[k]
		if !ok {
			continue
		}
		reasons = append(reasons, f.Text)
		score += f.W
		if f.Conf.Rank() > conf.Rank() {
			conf = f.Conf
		}
	}
	return reasons, score, conf
}

// tagLinuxProcess derives the traits the rule engine scores. env is the
// process's environment when it may be read, nil otherwise.
func tagLinuxProcess(p *Process, env []byte) []string {
	var fl []string
	exe := p.Exe
	if strings.HasSuffix(exe, " (deleted)") {
		exe = strings.TrimSuffix(exe, " (deleted)")
		p.Exe = exe
		// After a package upgrade every running daemon shows a deleted image
		// until it restarts. When the path holds a fresh file it is an
		// upgrade; when nothing is there any more the image was removed.
		if _, err := os.Stat(exe); err == nil || p.Container != "" {
			fl = append(fl, "exe_replaced")
		} else {
			fl = append(fl, "exe_missing")
		}
	}
	if strings.Contains(exe, "/memfd:") {
		fl = append(fl, "memfd")
	}
	name := strings.ToLower(p.Name)
	switch {
	case p.Cmdline == "" && exe != "":
		fl = append(fl, "kernel_thread_with_exe") // kernel threads have no image at all
	case exe != "" && (reKthreadArgv.MatchString(p.Cmdline) || LooksKthread(name)):
		fl = append(fl, "masquerade")
	}
	if TempLinuxPath(exe) || scratchDir(p.Cwd) {
		fl = append(fl, "temp_dir")
	}
	if HiddenLinuxPath(exe) {
		fl = append(fl, "hidden_dir")
	}
	// "system process on an odd path" only counts when the distribution also
	// ships that program: /usr/local/nginx/sbin/nginx is how the tarball
	// installs itself, not an impostor.
	if p.Container == "" && linuxSystemNames[name] && exe != "" && !CommandLinuxDir(exe) &&
		!strings.Contains(exe, "/merged/") && !strings.Contains(exe, "/overlay") && packagedName(name) {
		fl = append(fl, "system_name_wrong_path")
	}
	if _, score := ShellRisk(p.Cmdline); score >= 30 {
		fl = append(fl, "risky_cmdline")
	}
	// A port-forwarding / tunnel command line (socat bridging, ssh -L/-R/-D,
	// ProxyCommand) is not scored hard enough by ShellRisk alone to matter on
	// a stock binary like socat/nc/ssh; these processes are the tunnel itself.
	if reTunnelCmd.MatchString(p.Cmdline) {
		fl = append(fl, "tunnel_cmdline")
	}
	// A stock network tool whose command line names an external address is
	// almost always an operator: reaching out to an internet host by IP.
	if hasExternalArg(p.Cmdline) {
		fl = append(fl, "external_peer_cmdline")
	}
	if !isASCII(p.Name) {
		fl = append(fl, "non_ascii_name")
	}
	switch {
	case strings.HasPrefix(exe, "/home/") || strings.HasPrefix(exe, "/root/"):
		fl = append(fl, "user_dir")
	case p.Container == "" && (strings.HasPrefix(exe, "/opt/") || strings.HasPrefix(exe, "/var/") ||
		strings.HasPrefix(exe, "/srv/") || strings.HasPrefix(exe, "/usr/local/src/")):
		fl = append(fl, "programdata_dir")
	}
	if v, ok := environEntry(env, "LD_PRELOAD"); ok {
		// The value is a list; one non-system entry is enough to be an
		// injection, and an empty value (clearing the variable) is nothing.
		var libs []string
		for _, lib := range strings.FieldsFunc(v, func(r rune) bool { return r == ':' || r == ' ' }) {
			if lib != "" {
				libs = append(libs, lib)
			}
		}
		if len(libs) > 0 {
			system := true
			for _, lib := range libs {
				if !(strings.HasPrefix(lib, "/usr/lib") || strings.HasPrefix(lib, "/lib") || strings.HasPrefix(lib, "/usr/local/lib") ||
					strings.HasPrefix(lib, "/snap/") || strings.HasPrefix(lib, "/nix/")) {
					system = false
					break
				}
			}
			if system {
				fl = append(fl, "ld_preload_system")
			} else {
				fl = append(fl, "ld_preload")
			}
		}
	}
	return fl
}

// packagedName reports whether the distribution ships a program of that name
// in the usual command directories.
func packagedName(name string) bool {
	for _, d := range []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"} {
		if fileExists(d + name) {
			return true
		}
	}
	return false
}

// reTunnelCmd matches a command line that sets up a port forward or tunnel:
// socat bridging ports, ssh -L/-R/-D, a ProxyCommand, or a listener on a
// local port that forwards elsewhere.
var reTunnelCmd = regexp.MustCompile(`(?i)(\bsocat\b[^\n]*\bTCP[46]?-LISTEN:\S+[^\n]*\bTCP[46]?:|\bssh\b[^\n]*\s-[LRD][ \d]|\bssh\b[^\n]*\bProxyCommand\b)`)

// hasExternalArg reports whether any whitespace-separated token of a command
// line is an external (public) IP address: 45.153.240.11, [45.153.240.11]:4444.
func hasExternalArg(cmd string) bool {
	for _, tok := range strings.Fields(strings.NewReplacer(":", " ", ",", " ", "=", " ", "[", " ", "]", " ").Replace(cmd)) {
		if IsExternalIPStr(tok) {
			return true
		}
	}
	return false
}

// hiddenPIDs compares /proc with the kernel's own answer. Every PID the kernel
// knows can be signalled with signal 0, so one that answers but never shows up
// in two listings of /proc is being hidden. Candidates are collected first and
// resolved afterwards, so a passing thread or a racing process costs nothing.
func hiddenPIDs(c *Ctx, listed map[int]*Process) []HiddenProc {
	if procHidePID() {
		c.Skip("隐藏进程检测", "/proc 以 hidepid 挂载：其他用户的进程本就不可见，无法比对")
		return nil
	}
	// A seccomp filter that intercepts kill(2) answers success for every PID,
	// which makes the whole comparison meaningless.
	if pidExists(1<<22 + 1) {
		c.Skip("隐藏进程检测", "kill(pid,0) 对不存在的 PID 也返回成功（系统调用被拦截），无法比对")
		return nil
	}
	maxPID := pidMax()
	deadline := time.Now().Add(25 * time.Second)
	var cand []int
	for pid := 1; pid <= maxPID; pid++ {
		if pid&4095 == 0 && (c.Err() != nil || time.Now().After(deadline)) {
			c.Skip("隐藏进程检测", fmt.Sprintf("PID 探测进行到 %d 时超时（pid_max=%d），更高编号未探测", pid, maxPID))
			break
		}
		if listed[pid] != nil || !pidExists(pid) {
			continue
		}
		if cand = append(cand, pid); len(cand) >= 4096 {
			c.Skip("隐藏进程检测", "不可见 PID 超过 4096 个，未继续探测")
			break
		}
	}
	if len(cand) == 0 {
		return nil
	}
	// A process that appeared between the two listings was merely racing us.
	again := map[int]bool{}
	for _, p := range procPIDs() {
		again[p] = true
	}
	var hidden []HiddenProc
	for _, pid := range cand {
		if again[pid] || !pidExists(pid) {
			continue
		}
		if tg := tgidOf(pid); tg > 0 && tg != pid {
			continue // a thread of a live process, not a process of its own
		}
		if len(hidden) >= 200 {
			c.Skip("隐藏进程检测", "隐藏 PID 超过 200 个，未继续记录")
			break
		}
		note := "内核报告该 PID 存在（kill(pid,0) 成功或返回 EPERM），但进程列表中没有它"
		if fileExists(procPath(pid, "")) {
			note = "该 PID 的 /proc 目录仅在按名访问时可见，进程列表（getdents）中不出现：典型的 readdir 隐藏手法"
		}
		hidden = append(hidden, HiddenProc{PID: pid, Name: textFile(procPath(pid, "comm"), 64),
			Views: []string{"kill(0)"}, Note: note})
	}
	return hidden
}

// pidExists asks the kernel whether a PID is live: our own processes answer 0,
// other users' answer EPERM, and only a dead PID answers ESRCH.
func pidExists(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

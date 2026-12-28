//go:build linux

package collect

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// clockTicks is USER_HZ, the unit /proc/<pid>/stat counts start times in. It
// is one entry (AT_CLKTCK) of the auxiliary vector the kernel hands every
// process, readable back from /proc/self/auxv as native-endian pairs.
var clockTicks = func() int64 {
	const atCLKTCK = 17
	b := procRead("/proc/self/auxv", 4096)
	for i := 0; i+16 <= len(b); i += 16 {
		if binary.LittleEndian.Uint64(b[i:]) == atCLKTCK {
			if v := binary.LittleEndian.Uint64(b[i+8:]); v > 0 && v <= 100000 {
				return int64(v)
			}
		}
	}
	return 100
}()

// procRead reads at most max bytes of a procfs file. Files under /proc report
// a size of zero, so they have to be read rather than stated.
func procRead(path string, max int) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)))
	if err != nil && len(b) == 0 {
		return nil
	}
	return b
}

// textFile returns a small text file without surrounding whitespace.
func textFile(path string, max int) string {
	return strings.TrimSpace(string(procRead(path, max)))
}

func readLink(path string) string {
	s, err := os.Readlink(path)
	if err != nil {
		return ""
	}
	return s
}

func procPath(pid int, name string) string {
	return "/proc/" + strconv.Itoa(pid) + "/" + name
}

// procPIDs lists the numeric entries of /proc, lowest first.
func procPIDs() []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	out := make([]int, 0, len(entries))
	for _, e := range entries {
		if n, err := strconv.Atoi(e.Name()); err == nil && n > 0 {
			out = append(out, n)
		}
	}
	return out
}

var bootTimeCache time.Time

// bootTime reads btime (boot time in Unix seconds) from /proc/stat.
func bootTime() time.Time {
	if !bootTimeCache.IsZero() {
		return bootTimeCache
	}
	for _, line := range strings.Split(textFile("/proc/stat", 1<<20), "\n") {
		if strings.HasPrefix(line, "btime ") {
			if n, err := strconv.ParseInt(strings.TrimSpace(line[6:]), 10, 64); err == nil {
				bootTimeCache = time.Unix(n, 0)
			}
		}
	}
	return bootTimeCache
}

// pidMax is the kernel's pid_max, capped to what is worth probing.
func pidMax() int {
	n, err := strconv.Atoi(textFile("/proc/sys/kernel/pid_max", 64))
	if err != nil || n <= 0 {
		return 32768
	}
	return min(n, 1<<22)
}

// uidNames maps uids to account names from /etc/passwd.
func uidNames() map[int]string {
	m := map[int]string{}
	for _, line := range strings.Split(string(procRead("/etc/passwd", 2<<20)), "\n") {
		if e, ok := ParsePasswdLine(line); ok {
			m[e.UID] = e.Name
		}
	}
	return m
}

// procHidePID reports a /proc mounted with hidepid, where other users'
// processes are invisible by design and a missing /proc entry proves nothing.
func procHidePID() bool {
	for _, line := range strings.Split(textFile("/proc/mounts", 256<<10), "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 && f[1] == "/proc" && f[2] == "proc" {
			opts := strings.Join(f[3:], ",")
			return strings.Contains(opts, "hidepid") && !strings.Contains(opts, "hidepid=0")
		}
	}
	return false
}

// runningNames counts process names (comm) across /proc, so "is auditd
// running" needs one pass rather than one per name.
func runningNames(c *Ctx) map[string]int {
	m := map[string]int{}
	for i, pid := range procPIDs() {
		if i%256 == 0 && c.Err() != nil {
			break
		}
		if n := textFile(procPath(pid, "comm"), 64); n != "" {
			m[n]++
		}
	}
	return m
}

// activeUnits names the systemd units and containers that own at least one
// live process, as /proc/<pid>/cgroup reports them.
func activeUnits(c *Ctx) map[string]bool {
	m := map[string]bool{}
	for i, pid := range procPIDs() {
		if i%128 == 0 && c.Err() != nil {
			break
		}
		cg := ParseCgroup(string(procRead(procPath(pid, "cgroup"), 8192)))
		if cg.Unit != "" {
			m[cg.Unit] = true
		}
	}
	return m
}

// runTool runs a system utility, found by absolute path only, and returns up
// to max bytes of its output. ok is false when the tool is missing, cannot be
// run (usually: not root) or exits non-zero. Output that hit the size cap is
// still returned: a large ruleset cut short is evidence, not absence.
func runTool(ctx context.Context, name string, args []string, max int) (string, bool) {
	path, ok := SystemTool(name)
	if !ok {
		return "", false
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = 10 * time.Second // a grandchild holding the pipe must not block Wait
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", false
	}
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		return "", false
	}
	b, _ := io.ReadAll(io.LimitReader(stdout, int64(max)+1))
	truncated := len(b) > max
	if truncated {
		b = b[:max]
	}
	io.Copy(io.Discard, io.LimitReader(stdout, 4<<20))
	err = cmd.Wait()
	if ctx.Err() != nil {
		return "", false // the deadline fired mid-read: what came out is a fragment
	}
	if err != nil && !truncated {
		return "", false
	}
	return string(b), true
}

// fileMtime returns a file's modification time, or nil when it cannot be read.
func fileMtime(path string) *time.Time {
	st, err := os.Stat(path)
	if err != nil {
		return nil
	}
	if ts := st.ModTime(); !ts.IsZero() {
		return &ts
	}
	return nil
}

// fileOwner returns the owning uid, or -1 when it cannot be read.
func fileOwner(path string) int {
	st, err := os.Stat(path)
	if err != nil {
		return -1
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys != nil {
		return int(sys.Uid)
	}
	return -1
}

// fileMode returns a file's permission bits, or 0 when it cannot be read.
func fileMode(path string) os.FileMode {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.Mode()
}

// fileExists reports a plain file or directory at path.
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// fileLines streams a possibly large text file line by line and returns the
// number of lines handed to fn.
func fileLines(ctx context.Context, path string, fn func(line string)) (int, error) {
	if _, err := regular(path); err != nil {
		return 0, err
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := 0
	err = ForEachLine(ctx, f, func(line []byte) error {
		n++
		fn(string(line))
		return nil
	})
	return n, err
}

// scratchDir reports the directories every local user can write to; unlike
// TempLinuxPath it leaves out per-user runtime directories such as
// /run/user/1000, where a process may legitimately keep its working files.
func scratchDir(p string) bool {
	return strings.HasPrefix(p, "/tmp/") || strings.HasPrefix(p, "/var/tmp/") || strings.HasPrefix(p, "/dev/shm/") || p == "/tmp"
}

// environValue reads one variable out of the NUL-separated /proc/<pid>/environ.
// A set-but-empty variable yields "" and is told apart by environSet.
func environValue(b []byte, key string) string {
	v, _ := environEntry(b, key)
	return v
}

func environEntry(b []byte, key string) (string, bool) {
	prefix := []byte(key + "=")
	for len(b) > 0 {
		last := false
		i := bytes.IndexByte(b, 0)
		if i < 0 { // a read cut short mid-entry: this is the last one
			i, last = len(b), true
		}
		if bytes.HasPrefix(b[:i], prefix) {
			return strings.TrimSpace(string(b[len(prefix):i])), true
		}
		if last {
			break
		}
		b = b[i+1:]
	}
	return "", false
}

// tgidOf reads a process's thread-group id: the pid of its thread leader.
// /proc has a directory for every thread, and only the leader carries the
// state worth listing, so the other threads are told apart this way.
func tgidOf(pid int) int {
	for _, line := range linesOf(textFile(procPath(pid, "status"), 2048)) {
		if v, ok := strings.CutPrefix(line, "Tgid:"); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return n
			}
			return 0
		}
	}
	return 0
}

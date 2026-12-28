//go:build linux

package collect

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

// hideWindow has nothing to do on Linux.
func hideWindow(cmd *exec.Cmd) {}

// createTime returns the inode change time, the closest Linux has to a
// creation time; it also moves when metadata or permissions are touched.
func createTime(info os.FileInfo) time.Time {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return time.Unix(st.Ctim.Sec, int64(st.Ctim.Nsec))
	}
	return time.Time{}
}

// SystemTool locates a system utility by absolute path only, never through
// PATH, which malware can shadow. ok is false when the tool is not installed.
func SystemTool(name string) (path string, ok bool) {
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		p := dir + "/" + name
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0111 != 0 {
			return p, true
		}
	}
	return "", false
}

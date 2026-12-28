//go:build windows

package collect

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	ntdll    = syscall.NewLazyDLL("ntdll.dll")
)

// hideWindow keeps helper processes from flashing a console window.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000 /*CREATE_NO_WINDOW*/}
}

// createTime returns the file's creation time.
func createTime(info os.FileInfo) time.Time {
	if d, ok := info.Sys().(*syscall.Win32FileAttributeData); ok && d != nil {
		return time.Unix(0, d.CreationTime.Nanoseconds())
	}
	return time.Time{}
}

// SystemRoot is the Windows directory, never trusting PATH.
func SystemRoot() string {
	if v := os.Getenv("SystemRoot"); v != "" {
		return v
	}
	return `C:\Windows`
}

// SystemTool returns the absolute path of a tool in System32. An IR tool must
// not resolve system utilities through PATH, which malware can shadow.
func SystemTool(name string) string { return filepath.Join(SystemRoot(), "System32", name) }

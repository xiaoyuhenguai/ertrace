//go:build linux

package platform

import (
	"fmt"
	"os"
	"strings"
	"syscall"
)

// LowerPriority lowers CPU priority (nice 10); failure is harmless.
func LowerPriority() {
	_ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10)
}

func IsAdmin() bool { return os.Geteuid() == 0 }

func PeakMemMB() float64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			var kb int
			if n, _ := fmt.Sscanf(line, "VmHWM: %d kB", &kb); n == 1 {
				return float64(kb) / 1024
			}
		}
	}
	return 0
}

func OSVersion() string {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return "Linux"
	}
	return "Linux " + cstr(uts.Release[:]) + " " + cstr(uts.Machine[:])
}

func cstr(a []int8) string {
	b := make([]byte, 0, len(a))
	for _, c := range a {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

// ConsoleUTF8 is a no-op on Linux terminals, which are UTF-8 already.
func ConsoleUTF8() (restore func()) { return func() {} }

//go:build windows

package platform

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	ntdll                    = syscall.NewLazyDLL("ntdll.dll")
	procSetPriorityClass     = kernel32.NewProc("SetPriorityClass")
	procK32GetProcessMemInfo = kernel32.NewProc("K32GetProcessMemoryInfo")
	procRtlGetVersion        = ntdll.NewProc("RtlGetVersion")
	procGetConsoleMode       = kernel32.NewProc("GetConsoleMode")
	procGetConsoleOutputCP   = kernel32.NewProc("GetConsoleOutputCP")
	procSetConsoleOutputCP   = kernel32.NewProc("SetConsoleOutputCP")
)

const belowNormalPriorityClass = 0x00004000

// LowerPriority makes the process yield to normal applications on the host.
// The background scheduling class was tried first, but it starves the tool
// itself on a CPU-saturated host (e.g. ransomware or miners encrypting), which
// is exactly when it has to finish; below-normal keeps it moving.
func LowerPriority() {
	h, _ := syscall.GetCurrentProcess()
	procSetPriorityClass.Call(uintptr(h), belowNormalPriorityClass)
}

type processMemoryCounters struct {
	Size, PageFaultCount                                                 uint32
	PeakWorkingSetSize, WorkingSetSize                                   uintptr
	QuotaPeakPagedPool, QuotaPagedPool, QuotaPeakNonPaged, QuotaNonPaged uintptr
	PagefileUsage, PeakPagefileUsage                                     uintptr
}

func PeakMemMB() float64 {
	var pmc processMemoryCounters
	pmc.Size = uint32(unsafe.Sizeof(pmc))
	h, _ := syscall.GetCurrentProcess()
	r, _, _ := procK32GetProcessMemInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.Size))
	if r == 0 {
		return 0
	}
	return float64(pmc.PeakWorkingSetSize) / (1 << 20)
}

type osVersionInfo struct {
	Size, Major, Minor, Build, PlatformID uint32
	CSDVersion                            [128]uint16
}

func OSVersion() string {
	v := rtlVersion()
	if v.Build == 0 {
		return "Windows (unknown version)"
	}
	return fmt.Sprintf("Windows %d.%d (build %d)", v.Major, v.Minor, v.Build)
}

// BuildNumber returns the OS build (e.g. 26100), or 0 when unavailable.
func BuildNumber() uint32 { return rtlVersion().Build }

func rtlVersion() osVersionInfo {
	var v osVersionInfo
	v.Size = uint32(unsafe.Sizeof(v))
	if r, _, _ := procRtlGetVersion.Call(uintptr(unsafe.Pointer(&v))); r != 0 {
		return osVersionInfo{}
	}
	return v
}

func IsAdmin() bool {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer tok.Close()
	var elev, n uint32
	if err := syscall.GetTokenInformation(tok, 20 /*TokenElevation*/, (*byte)(unsafe.Pointer(&elev)), 4, &n); err != nil {
		return false
	}
	return elev != 0
}

// ConsoleUTF8 switches the attached console to UTF-8 so Chinese output is not
// garbled; when output is redirected there is nothing to switch.
func ConsoleUTF8() (restore func()) {
	var mode uint32
	if r, _, _ := procGetConsoleMode.Call(uintptr(syscall.Stdout), uintptr(unsafe.Pointer(&mode))); r == 0 {
		return func() {}
	}
	old, _, _ := procGetConsoleOutputCP.Call()
	procSetConsoleOutputCP.Call(65001)
	return func() { procSetConsoleOutputCP.Call(old) }
}

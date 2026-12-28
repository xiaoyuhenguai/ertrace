//go:build windows

package collect

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Process enumeration and inspection, all through three independent kernel
// paths so a process hidden from one of them still shows up in the others.
var (
	procCreateToolhelp32Snapshot  = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW           = kernel32.NewProc("Process32FirstW")
	procProcess32NextW            = kernel32.NewProc("Process32NextW")
	procGetExitCodeProcess        = kernel32.NewProc("GetExitCodeProcess")
	procQueryFullProcessImageName = kernel32.NewProc("QueryFullProcessImageNameW")
	procGetProcessTimes           = kernel32.NewProc("GetProcessTimes")
	procReadProcessMemory         = kernel32.NewProc("ReadProcessMemory")
	procIsWow64Process            = kernel32.NewProc("IsWow64Process")
	procOpenProcessToken          = advapi32.NewProc("OpenProcessToken")
	procGetTokenInformation       = advapi32.NewProc("GetTokenInformation")
	procLookupAccountSidW         = advapi32.NewProc("LookupAccountSidW")

	procNtQuerySystemInformation  = ntdll.NewProc("NtQuerySystemInformation")
	procNtQueryInformationProcess = ntdll.NewProc("NtQueryInformationProcess")
)

const (
	th32csSnapProcess             = 0x2
	procQueryLimited              = 0x1000
	procQueryInfo                 = 0x0400
	procVMRead                    = 0x0010
	stillActive                   = 259
	statusInfoLengthMismatch      = 0xC0000004
	systemProcessInformationClass = 5
	tokenQuery                    = 0x0008
)

// collectStart anchors the stage timings printed with ERTRACE_DEBUG=1.
var collectStart = time.Now()

// processEntry32W mirrors PROCESSENTRY32W (568 bytes on x64).
type processEntry32W struct {
	Size, Usage, ProcessID             uint32
	_                                  uint32
	DefaultHeapID                      uintptr
	ModuleID, Threads, ParentProcessID uint32
	BasePriority                       int32
	Flags                              uint32
	ExeFile                            [260]uint16
}

// sysProc is one entry from NtQuerySystemInformation.
type sysProc struct {
	PID, PPID int
	Name      string
	Session   int
	Start     time.Time
	Threads   int
}

// toolhelpView lists processes through CreateToolhelp32Snapshot.
func toolhelpView() (map[int]Process, error) {
	snap, _, callErr := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if snap == ^uintptr(0) {
		return nil, callErr
	}
	defer syscall.CloseHandle(syscall.Handle(snap))
	out := make(map[int]Process)
	var pe processEntry32W
	pe.Size = uint32(unsafe.Sizeof(pe))
	for r, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&pe))); r != 0; r, _, _ = procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&pe))) {
		out[int(pe.ProcessID)] = Process{
			PID:     int(pe.ProcessID),
			PPID:    int(pe.ParentProcessID),
			Name:    syscall.UTF16ToString(pe.ExeFile[:]),
			Threads: int(pe.Threads),
		}
	}
	return out, nil
}

// systemView lists processes through the NT native API.
func systemView() ([]sysProc, error) {
	size := 1 << 20
	for range 8 {
		buf := make([]byte, size)
		var ret uint32
		st, _, _ := procNtQuerySystemInformation.Call(systemProcessInformationClass,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(size), uintptr(unsafe.Pointer(&ret)))
		if uint32(st) == statusInfoLengthMismatch {
			size *= 2
			continue
		}
		if st != 0 {
			return nil, fmt.Errorf("NtQuerySystemInformation 失败 0x%08X", uint32(st))
		}
		return parseSystemProcesses(buf[:ret]), nil
	}
	return nil, fmt.Errorf("进程信息缓冲区超出上限")
}

// parseSystemProcesses walks the self-describing SYSTEM_PROCESS_INFORMATION array.
func parseSystemProcesses(buf []byte) []sysProc {
	var out []sysProc
	base := uintptr(unsafe.Pointer(&buf[0]))
	const header = 104 // up to and including SessionId
	for off := 0; off+header <= len(buf); {
		next := int(binary.LittleEndian.Uint32(buf[off:]))
		sp := sysProc{
			PID:     int(*(*uintptr)(unsafe.Pointer(&buf[off+80]))),
			PPID:    int(*(*uintptr)(unsafe.Pointer(&buf[off+88]))),
			Session: int(binary.LittleEndian.Uint32(buf[off+100:])),
			Threads: int(binary.LittleEndian.Uint32(buf[off+4:])),
		}
		nameLen := int(binary.LittleEndian.Uint16(buf[off+56:]))
		namePtr := *(*uintptr)(unsafe.Pointer(&buf[off+64]))
		if idx := int64(namePtr) - int64(base); nameLen > 0 && idx >= 0 && (idx+int64(nameLen)) <= int64(len(buf)) {
			sp.Name = syscall.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[idx])), nameLen/2))
		}
		if ctime := int64(binary.LittleEndian.Uint64(buf[off+32:])); ctime > 0 {
			sp.Start = filetime(ctime)
		}
		if sp.PID > 0 {
			out = append(out, sp)
		}
		if next <= 0 {
			break
		}
		off += next
	}
	return out
}

func queryImageName(h syscall.Handle) string {
	var size uint32 = 1024
	buf := make([]uint16, size)
	r, _, _ := procQueryFullProcessImageName.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

func procTimes(h syscall.Handle) time.Time {
	var create, exit, kernel, user int64
	r, _, _ := procGetProcessTimes.Call(uintptr(h), uintptr(unsafe.Pointer(&create)), uintptr(unsafe.Pointer(&exit)),
		uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)))
	if r == 0 || create <= 0 {
		return time.Time{}
	}
	return filetime(create)
}

// procUser returns domain\user of the process token.
func procUser(h syscall.Handle) string {
	var tok syscall.Handle
	if r, _, _ := procOpenProcessToken.Call(uintptr(h), tokenQuery, uintptr(unsafe.Pointer(&tok))); r == 0 {
		return ""
	}
	defer syscall.CloseHandle(tok)
	var need uint32
	procGetTokenInformation.Call(uintptr(tok), 1 /*TokenUser*/, 0, 0, uintptr(unsafe.Pointer(&need)))
	if need == 0 || need > 65536 {
		return ""
	}
	buf := make([]byte, need)
	if r, _, _ := procGetTokenInformation.Call(uintptr(tok), 1, uintptr(unsafe.Pointer(&buf[0])), uintptr(need), uintptr(unsafe.Pointer(&need))); r == 0 {
		return ""
	}
	// TOKEN_USER { SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; } }
	sid := *(*uintptr)(unsafe.Pointer(&buf[0]))
	return sidToName(buf, sid)
}

var (
	sidMu    sync.Mutex
	sidCache = map[string]string{}
)

// sidToName resolves a SID located inside buf via LookupAccountSidW, caching by SID text.
func sidToName(buf []byte, sidPtr uintptr) string {
	key := sidText(buf, sidPtr)
	sidMu.Lock()
	if n, ok := sidCache[key]; ok {
		sidMu.Unlock()
		return n
	}
	sidMu.Unlock()
	n := SIDName(key)
	sidMu.Lock()
	sidCache[key] = n
	sidMu.Unlock()
	return n
}

// sidText renders a SID structure as S-1-5-21-... without copying it.
func sidText(buf []byte, p uintptr) string {
	base := uintptr(unsafe.Pointer(&buf[0]))
	if p < base || (p-base)%8 != 0 || int(p-base)+8 > len(buf) {
		return ""
	}
	i := int(p - base)
	rev, count := buf[i], buf[i+1]
	if rev != 1 || count > 15 || i+8+int(count)*4 > len(buf) {
		return ""
	}
	auth := uint64(0)
	for _, b := range buf[i+2 : i+8] {
		auth = auth<<8 | uint64(b)
	}
	s := fmt.Sprintf("S-1-%d", auth)
	for j := 0; j < int(count); j++ {
		s += "-" + fmt.Sprint(binary.LittleEndian.Uint32(buf[i+8+j*4:]))
	}
	return s
}

// procCmdline reads the command line out of the target's PEB. It needs
// PROCESS_VM_READ, so other users' processes yield "" unless the tool is elevated.
func procCmdline(h syscall.Handle) string {
	var peb uintptr
	var wow64 int32
	if r, _, _ := procIsWow64Process.Call(uintptr(h), uintptr(unsafe.Pointer(&wow64))); r != 0 && wow64 != 0 {
		var peb32 uint32
		var ret uint32
		if st, _, _ := procNtQueryInformationProcess.Call(uintptr(h), 26, /*ProcessWow64Information*/
			uintptr(unsafe.Pointer(&peb32)), 4, uintptr(unsafe.Pointer(&ret))); st != 0 || peb32 == 0 {
			return ""
		}
		var params32 uint32
		if !readRemote(h, uintptr(peb32)+0x10, unsafe.Pointer(&params32), 4) {
			return ""
		}
		var us [12]byte // UNICODE_STRING32
		if !readRemote(h, uintptr(params32)+0x4C, unsafe.Pointer(&us[0]), 12) {
			return ""
		}
		n := int(binary.LittleEndian.Uint16(us[0:]))
		ptr := uintptr(binary.LittleEndian.Uint32(us[8:]))
		return readRemoteString(h, ptr, n)
	}
	// 64-bit target: PROCESS_BASIC_INFORMATION.PebBaseAddress is the second pointer.
	var pbi [6]uintptr
	var ret uint32
	if st, _, _ := procNtQueryInformationProcess.Call(uintptr(h), 0,
		uintptr(unsafe.Pointer(&pbi[0])), uintptr(unsafe.Sizeof(pbi)), uintptr(unsafe.Pointer(&ret))); st != 0 {
		return ""
	}
	peb = pbi[1]
	var params uintptr
	if peb == 0 || !readRemote(h, peb+0x20, unsafe.Pointer(&params), 8) || params == 0 {
		return ""
	}
	var us [16]byte // UNICODE_STRING
	if !readRemote(h, params+0x70, unsafe.Pointer(&us[0]), 16) {
		return ""
	}
	n := int(binary.LittleEndian.Uint16(us[0:]))
	ptr := *(*uintptr)(unsafe.Pointer(&us[8]))
	return readRemoteString(h, ptr, n)
}

func readRemoteString(h syscall.Handle, ptr uintptr, n int) string {
	if n <= 0 || n > 65536 || n%2 != 0 || ptr == 0 {
		return ""
	}
	buf := make([]byte, n)
	if !readRemote(h, ptr, unsafe.Pointer(&buf[0]), n) {
		return ""
	}
	return u16Bytes(buf)
}

func readRemote(h syscall.Handle, addr uintptr, dst unsafe.Pointer, n int) bool {
	var got uintptr
	r, _, _ := procReadProcessMemory.Call(uintptr(h), addr, uintptr(dst), uintptr(n), uintptr(unsafe.Pointer(&got)))
	return r != 0 && int(got) == n
}

// hiddenCand carries what the probe learned about one unlisted PID.
// (kept unexported: it only lives between probe and confirmation)
type hiddenProc struct {
	PID   int
	Name  string
	exe   string
	start time.Time
	user  string
	Note  string
}

// findHidden looks for processes that are alive but absent from every
// enumeration view (the signature of a usermode rootkit). Two kinds of noise
// are filtered out:
//   - zombies: exited processes kept alive by a stray handle answer OpenProcess
//     but are not STILL_ACTIVE;
//   - newborns: processes started after the snapshots were taken. Their
//     creation time is later than the snapshot, so they are not "hidden".
//
// PIDs that exist but refuse to be opened and are listed nowhere are returned
// in the second slice. Without elevation they cannot be told from exited
// processes owned by another account, so the caller reports them as a limit of
// the run rather than as a finding.
func findHidden(known map[int]bool, viewedAt time.Time) (out []hiddenProc, denied []int) {
	debug := os.Getenv("ERTRACE_DEBUG") != ""
	var openable []int
	for pid := 4; pid <= 1<<17; pid += 4 { // PIDs are DWORD-aligned
		if known[pid] {
			continue
		}
		h, err := syscall.OpenProcess(procQueryLimited, false, uint32(pid))
		if err != nil {
			if err == syscall.ERROR_ACCESS_DENIED {
				denied = append(denied, pid)
			}
			continue
		}
		var code uint32
		r, _, _ := procGetExitCodeProcess.Call(uintptr(h), uintptr(unsafe.Pointer(&code)))
		born := procTimes(h)
		syscall.CloseHandle(h)
		if r != 0 && code == stillActive && !born.IsZero() && born.Before(viewedAt.Add(-100*time.Millisecond)) {
			openable = append(openable, pid)
		}
	}
	// One more look at the list: a PID that showed up since was an enumeration
	// race, not a hidden process.
	view, verr := toolhelpView()
	for _, pid := range openable {
		if _, listed := view[pid]; verr == nil && listed {
			continue
		}
		h, err := syscall.OpenProcess(procQueryLimited, false, uint32(pid))
		if err != nil {
			continue // exited meanwhile
		}
		hp := hiddenProc{PID: pid, exe: queryImageName(h), start: procTimes(h), user: procUser(h), Note: "存活进程可按 PID 打开，但不出现在任何进程枚举结果中"}
		syscall.CloseHandle(h)
		if hp.exe != "" {
			hp.Name = filepath.Base(hp.exe)
		}
		if debug {
			fmt.Fprintf(os.Stderr, "[debug] hidden pid=%d exe=%q born=%s viewedAt=%s\n", pid, hp.exe, hp.start.Format(time.RFC3339Nano), viewedAt.Format(time.RFC3339Nano))
		}
		out = append(out, hp)
	}
	stable := denied[:0]
	for _, pid := range denied {
		if _, listed := view[pid]; verr == nil && listed {
			continue
		}
		stable = append(stable, pid)
	}
	if debug && len(stable) > 0 {
		fmt.Fprintf(os.Stderr, "[debug] denied unlisted pids: %d (e.g. %v)\n", len(stable), stable[:min(len(stable), 8)])
	}
	return out, stable
}

// protectedPaths lists where core Windows process names may legitimately live.
var protectedPaths = map[string][]string{
	"svchost.exe":               {`\windows\system32\svchost.exe`},
	"csrss.exe":                 {`\windows\system32\csrss.exe`},
	"smss.exe":                  {`\windows\system32\smss.exe`},
	"wininit.exe":               {`\windows\system32\wininit.exe`},
	"winlogon.exe":              {`\windows\system32\winlogon.exe`},
	"services.exe":              {`\windows\system32\services.exe`},
	"lsass.exe":                 {`\windows\system32\lsass.exe`},
	"dwm.exe":                   {`\windows\system32\dwm.exe`},
	"explorer.exe":              {`\windows\explorer.exe`},
	"taskhostw.exe":             {`\windows\system32\taskhostw.exe`},
	"conhost.exe":               {`\windows\system32\conhost.exe`},
	"runtimebroker.exe":         {`\windows\system32\runtimebroker.exe`},
	"sihost.exe":                {`\windows\system32\sihost.exe`},
	"ctfmon.exe":                {`\windows\system32\ctfmon.exe`},
	"spoolsv.exe":               {`\windows\system32\spoolsv.exe`},
	"dllhost.exe":               {`\windows\system32\dllhost.exe`, `\windows\syswow64\dllhost.exe`},
	"mmc.exe":                   {`\windows\system32\mmc.exe`},
	"regsvr32.exe":              {`\windows\system32\regsvr32.exe`, `\windows\syswow64\regsvr32.exe`},
	"rundll32.exe":              {`\windows\system32\rundll32.exe`, `\windows\syswow64\rundll32.exe`},
	"cmd.exe":                   {`\windows\system32\cmd.exe`, `\windows\syswow64\cmd.exe`},
	"powershell.exe":            {`\windows\system32\windowspowershell\v1.0\powershell.exe`, `\windows\syswow64\windowspowershell\v1.0\powershell.exe`},
	"wscript.exe":               {`\windows\system32\wscript.exe`, `\windows\syswow64\wscript.exe`},
	"cscript.exe":               {`\windows\system32\cscript.exe`, `\windows\syswow64\cscript.exe`},
	"mshta.exe":                 {`\windows\system32\mshta.exe`, `\windows\syswow64\mshta.exe`},
	"taskmgr.exe":               {`\windows\system32\taskmgr.exe`},
	"logonui.exe":               {`\windows\system32\logonui.exe`},
	"audiodg.exe":               {`\windows\system32\audiodg.exe`},
	"fontdrvhost.exe":           {`\windows\system32\fontdrvhost.exe`},
	"searchindexer.exe":         {`\windows\system32\searchindexer.exe`},
	"smartscreen.exe":           {`\windows\system32\smartscreen.exe`},
	"wudfhost.exe":              {`\windows\system32\wudfhost.exe`},
	"msmpeng.exe":               {`\programdata\microsoft\windows defender\platform\`, `\program files\windows defender\`},
	"nissrv.exe":                {`\programdata\microsoft\windows defender\platform\`, `\program files\windows defender\`},
	"securityhealthservice.exe": {`\windows\system32\securityhealthservice.exe`, `\programdata\microsoft\windows defender\platform\`},
}

// singleInstance names that must never appear twice.
var singleInstance = map[string]bool{"lsass.exe": true, "services.exe": true, "wininit.exe": true, "smss.exe": true, "spoolsv.exe": true}

// masqueradeTargets are names malware imitates with small spelling changes.
var masqueradeTargets = []string{"svchost", "csrss", "wininit", "winlogon", "services", "lsass", "smss", "explorer", "dwm", "taskhostw", "conhost", "runtimebroker", "sihost", "ctfmon", "spoolsv", "dllhost", "regsvr32", "rundll32", "powershell", "wscript", "cscript", "mshta", "taskmgr", "logonui", "audiodg", "searchindexer", "smartscreen", "msmpeng", "backgroundtaskhost", "textinputhost"}

// CollectProcesses builds the process inventory and tags every process with
// the traits the rule engine scores later.
func CollectProcesses(c *Ctx) (*Result, error) {
	debug := os.Getenv("ERTRACE_DEBUG") != ""
	mark := func(stage string) {
		if debug {
			fmt.Fprintf(os.Stderr, "[debug] processes: %s at %.2fs\n", stage, time.Since(collectStart).Seconds())
		}
	}
	if c.Opts.Privileged {
		EnableDebugPrivilege()
	}
	viewedAt := time.Now()
	tool, err := toolhelpView()
	if err != nil {
		c.Fail("进程列表(Toolhelp)", err)
	}
	sys, err := systemView()
	if err != nil {
		c.Fail("进程列表(NtQuerySystemInformation)", err)
	}
	mark("enumerated")
	all := make(map[int]*Process, len(tool)+len(sys))
	for pid, p := range tool {
		cp := p
		all[pid] = &cp
	}
	for _, s := range sys {
		if p, ok := all[s.PID]; ok {
			p.PPID, p.Session = s.PPID, s.Session
			if p.Name == "" {
				p.Name = s.Name
			}
			if !s.Start.IsZero() {
				p.Start = TimePtr(s.Start)
			}
			if s.Threads > p.Threads {
				p.Threads = s.Threads
			}
		} else {
			all[s.PID] = &Process{PID: s.PID, PPID: s.PPID, Name: s.Name, Session: s.Session, Threads: s.Threads, Start: TimePtr(s.Start)}
		}
	}

	// Third view: PIDs that are alive yet listed by neither enumeration. The
	// creation time settles races: a process born before the snapshots were
	// taken should be in them, one born after is simply new.
	known := make(map[int]bool, len(all))
	for pid := range all {
		known[pid] = true
	}
	var hidden []HiddenProc
	probed, denied := findHidden(known, viewedAt)
	if !c.Opts.Privileged && len(denied) > 0 {
		sample := make([]string, 0, min(len(denied), 8))
		for _, pid := range denied[:min(len(denied), 8)] {
			sample = append(sample, strconv.Itoa(pid))
		}
		c.Skip("隐藏进程检测", fmt.Sprintf("非管理员权限：%d 个 PID 拒绝访问且未出现在进程列表中(如 %s)，无法区分已退出的其他账号进程与被隐藏的进程，建议以管理员身份复测",
			len(denied), strings.Join(sample, ",")))
	}
	if c.Opts.Privileged {
		// With SeDebugPrivilege nothing legitimate refuses to be opened, so an
		// unlisted PID that still does is as good as a hidden process.
		for _, pid := range denied {
			probed = append(probed, hiddenProc{PID: pid, Note: "存活 PID 拒绝访问且不出现在任何进程枚举结果中"})
		}
	}
	for _, hp := range probed {
		p := &Process{PID: hp.PID, Name: hp.Name, Exe: hp.exe, Start: TimePtr(hp.start), User: hp.user}
		p.Flags = append(p.Flags, "hidden_process")
		all[hp.PID] = p
		hidden = append(hidden, HiddenProc{PID: hp.PID, Name: hp.Name, Views: []string{"OpenProcess"}, Note: hp.Note})
	}

	svcByPID := servicePIDs()
	parentName := make(map[int]string, len(all))
	for pid, p := range all {
		parentName[pid] = p.Name
	}

	items := make([]Process, 0, len(all))
	mark("probed")
	// Signature verification is the expensive step (catalog lookups can take
	// tens of milliseconds each), so it is limited to images outside the
	// Windows and Program Files trees and to a time budget.
	sigDeadline := time.Now().Add(8 * time.Second)
	sigCount := 0
	for _, p := range all {
		if p.PID == 0 || p.PID == 4 {
			continue
		}
		describeProcess(p)
		p.Parent = parentName[p.PPID]
		p.Service = svcByPID[p.PID]
		if p.Exe != "" && time.Now().Before(sigDeadline) && signatureWorth(p.Exe) {
			p.Signed, p.Signer = Signature(p.Exe)
			sigCount++
		}
		items = append(items, *p)
	}
	mark(fmt.Sprintf("described (%d signature checks)", sigCount))
	sort.Slice(items, func(i, j int) bool { return items[i].PID < items[j].PID })
	tagProcesses(items)
	mark("tagged")
	pr := &Processes{Count: len(items), Hidden: hidden, Items: items}
	if c.Err() != nil {
		c.Skip("进程采集", ErrText(c.Err()))
	}
	return ModuleResult("processes", "processes.json", pr, nil), nil
}

// signatureWorth decides whether an image is worth the cost of a signature
// check: anything outside the platform's own directories, where malware lives.
func signatureWorth(exe string) bool {
	return !SystemWinPath(exe) && !strings.Contains(exe, `\globalroot\`)
}

func describeProcess(p *Process) {
	h, err := syscall.OpenProcess(procQueryLimited, false, uint32(p.PID))
	if err != nil {
		return
	}
	defer syscall.CloseHandle(h)
	if p.Exe == "" {
		p.Exe = queryImageName(h)
	}
	if p.Start == nil {
		if t := procTimes(h); !t.IsZero() {
			p.Start = TimePtr(t)
		}
	}
	if p.User == "" {
		p.User = procUser(h)
	}
	if h2, err := syscall.OpenProcess(procQueryInfo|procVMRead, false, uint32(p.PID)); err == nil {
		p.Cmdline = Redact(procCmdline(h2))
		syscall.CloseHandle(h2)
	}
	if p.Name == "" && p.Exe != "" {
		p.Name = filepath.Base(p.Exe)
	}
}

// tagProcesses sets the Flags the rule engine scores. Pure string logic, so it
// is unit-testable on any build.
func tagProcesses(items []Process) {
	seen := map[string]int{}
	for i := range items {
		seen[strings.ToLower(items[i].Name)]++
	}
	for i := range items {
		p := &items[i]
		exe := strings.ToLower(p.Exe)
		base := strings.ToLower(filepath.Base(exe))
		name := strings.ToLower(p.Name)
		switch {
		case exe == "":
			// path hidden by protection; nothing more can be said about it
		case !fileExists(exe):
			p.Flags = append(p.Flags, "exe_missing")
		}
		if exe != "" && TempWinPath(exe) {
			p.Flags = append(p.Flags, "temp_dir")
		} else if exe != "" && WritableWinPath(exe) {
			p.Flags = append(p.Flags, "user_dir")
		}
		if exe != "" && ProgramDataWinPath(exe) {
			p.Flags = append(p.Flags, "programdata_dir")
		}
		if allowed, ok := protectedPaths[name]; ok && exe != "" && !hasAnySuffix(exe, allowed) {
			p.Flags = append(p.Flags, "system_name_wrong_path")
		}
		// The image name is only comparable when the path could be read; protected
		// system processes hide it from a non-elevated run.
		if exe != "" && name != "" && base != name {
			p.Flags = append(p.Flags, "name_image_mismatch")
		}
		if isMasquerade(name) {
			p.Flags = append(p.Flags, "masquerade")
		}
		if isNonASCIIName(name) {
			p.Flags = append(p.Flags, "non_ascii_name")
		}
		switch p.Signed {
		case SigUnsigned:
			if SystemWinPath(exe) {
				p.Flags = append(p.Flags, "unsigned_system_dir")
			} else {
				p.Flags = append(p.Flags, "unsigned")
			}
		case SigUntrusted, SigModified:
			if SystemWinPath(exe) {
				p.Flags = append(p.Flags, "bad_sig_system_dir")
			} else {
				p.Flags = append(p.Flags, "untrusted_sig")
			}
		}
		if seen[name] > 1 && singleInstance[name] {
			p.Flags = append(p.Flags, "multi_instance")
		}
		if strings.HasPrefix(exe, `\\`) {
			p.Flags = append(p.Flags, "network_share_exe")
		}
		if p.Cmdline != "" {
			if _, score := CmdRisk(p.Cmdline); score >= 30 {
				p.Flags = append(p.Flags, "risky_cmdline")
			}
		}
	}
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}

func hasAnySuffix(s string, suffixes []string) bool {
	for _, suf := range suffixes {
		if strings.HasSuffix(s, suf) || strings.Contains(s, suf) {
			return true
		}
	}
	return false
}

// isMasquerade flags look-alike names: one edit away from a system process, or
// padded with spaces/dots to look identical in a process list.
func isMasquerade(name string) bool {
	if name == "" {
		return false
	}
	stem := strings.TrimSuffix(name, ".exe")
	if stem != strings.TrimSpace(stem) || strings.Contains(name, " .exe") || strings.Contains(name, ".exe.") {
		return true
	}
	if len(stem) < 5 {
		return false
	}
	for _, t := range masqueradeTargets {
		if stem != t && editDistanceOne(stem, t) {
			return true
		}
	}
	return false
}

// isNonASCIIName flags process names containing non-ASCII letters, a common
// homoglyph trick (Cyrillic "о"/"с"/"е" in "svchost").
func isNonASCIIName(name string) bool {
	for _, r := range name {
		if r > 0x7f {
			return true
		}
	}
	return false
}

// editDistanceOne reports whether a and b differ by at most one edit and are not equal.
func editDistanceOne(a, b string) bool {
	if a == b {
		return false
	}
	ra, rb := []rune(a), []rune(b)
	if len(ra) > len(rb)+1 || len(rb) > len(ra)+1 {
		return false
	}
	if len(ra) == len(rb) {
		diff := 0
		for i := range ra {
			if ra[i] != rb[i] {
				diff++
				if diff > 1 {
					return false
				}
			}
		}
		return true
	}
	short, long := ra, rb
	if len(ra) > len(rb) {
		short, long = rb, ra
	}
	i, j, used := 0, 0, false
	for i < len(short) && j < len(long) {
		if short[i] == long[j] {
			i++
			j++
			continue
		}
		if used {
			return false
		}
		used = true
		j++
	}
	return true
}

// servicePIDs maps service host PIDs to service names, via the SCM.
func servicePIDs() map[int]string {
	out := map[int]string{}
	for _, s := range EnumServices(svcWin32 | svcDriver) {
		if s.PID == 0 {
			continue
		}
		if out[s.PID] == "" {
			out[s.PID] = s.Name
		} else if len(out[s.PID]) < 200 {
			out[s.PID] += "," + s.Name
		}
	}
	return out
}

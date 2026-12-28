//go:build linux

package collect

import (
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// CollectKernel looks for a rootkit's traces in what the kernel says about
// itself: modules it has loaded but does not list, the user-mode helper paths
// it runs as root on events, a preloaded library, and the kernel log.
func CollectKernel(c *Ctx) (*Result, error) {
	k := &KernelInfo{}
	var fs []Finding
	add := func(cat, title, detail string, sev Severity, conf Confidence) {
		fs = append(fs, Finding{Module: "kernel", Category: cat, Title: title, Detail: Clip(detail, 600),
			Severity: sev, Confidence: conf, Score: sev.Rank() * 18})
	}

	// Modules: /proc/modules is the list a rootkit filters; /sys/module and
	// the symbol table are populated elsewhere and are compared against it.
	listed := map[string]bool{}
	var names []string
	modsText := textFile("/proc/modules", 8<<20)
	if modsText == "" && inContainer() != "" {
		// A container sees the host's /sys but its own /proc/modules is often
		// masked to an empty file; comparing the two would blame every module.
		modsText = ""
		k.Notes = append(k.Notes, "/proc/modules 为空（容器内常见），未做模块列表比对")
	} else {
		for _, line := range linesOf(modsText) {
			if f := strings.Fields(line); len(f) > 0 {
				listed[f[0]] = true
				names = append(names, f[0])
			}
		}
	}
	sort.Strings(names)
	k.Modules = names[:min(len(names), 300)]
	hidden := map[string]bool{}
	if entries, err := os.ReadDir("/sys/module"); err == nil {
		for _, e := range entries {
			// Only code loaded as a module has an initstate; built-in code has none.
			if !listed[e.Name()] && fileExists("/sys/module/"+e.Name()+"/initstate") {
				hidden[e.Name()] = true
			}
		}
	}
	if n, err := fileLines(c, "/proc/kallsyms", func(line string) {
		// Every symbol of a loadable module is tagged "[name]"; built-in code is not.
		if i := strings.LastIndexByte(line, '['); i >= 0 && strings.HasSuffix(line, "]") {
			name := line[i+1 : len(line)-1]
			// "[bpf]" is the pseudo-module the kernel tags BPF JIT programs
			// with: they are not modules and never appear in /proc/modules.
			if name != "bpf" && !listed[name] {
				hidden[name] = true
			}
		}
	}); n == 0 && err != nil && !os.IsNotExist(err) {
		k.Notes = append(k.Notes, "/proc/kallsyms 不可读（需要 root 或 kptr_restrict 放行），未做符号表比对")
	}
	for name := range hidden {
		if len(k.Hidden) < 50 {
			k.Hidden = append(k.Hidden, name)
		}
	}
	sort.Strings(k.Hidden)
	for _, name := range k.Hidden {
		add(CatDefenseEvasion, "内核模块不在模块列表中", "模块 "+name+" 已加载（见 /sys/module 或 /proc/kallsyms），但 /proc/modules 没有列出它", SevHigh, ConfMedium)
	}

	// The kernel runs these as root when something happens.
	if v := textFile("/proc/sys/kernel/modprobe", 256); v != "" && !ordinaryModprobe(v) {
		add(CatPersistence, "modprobe 路径被改写", "kernel.modprobe="+v+"：内核遇到未知的协议或文件系统时会以 root 运行该程序", SevHigh, ConfHigh)
	}
	if v := textFile("/proc/sys/kernel/core_pattern", 256); strings.HasPrefix(v, "|") {
		prog := ""
		if f := strings.Fields(v[1:]); len(f) > 0 {
			prog = f[0]
		}
		if knownCoreHandler(prog) && fileExists(prog) {
			k.Notes = append(k.Notes, "core_pattern 使用发行版自带的崩溃收集器 "+prog)
		} else {
			add(CatPersistence, "core_pattern 被指向管道程序", "kernel.core_pattern="+Clip(v, 200)+"：任何进程崩溃时内核都会以 root 运行它", SevHigh, ConfHigh)
		}
	}
	// Both paths expose the same uevent helper; report it once.
	if v := firstOf([]string{textFile("/sys/kernel/uevent_helper", 256), textFile("/proc/sys/kernel/hotplug", 256)}); v != "" &&
		v != "/sbin/mdev" && v != "/sbin/hotplug" && v != "/init" {
		add(CatPersistence, "uevent 助手被设置", "uevent_helper="+v+"：每次设备事件都会以 root 运行该程序", SevMedium, ConfHigh)
	}

	// A preloaded library runs inside every dynamically linked program.
	k.Preload = strings.TrimSpace(string(procRead("/etc/ld.so.preload", 65536)))
	var libs []string
	for _, line := range linesOf(k.Preload) {
		if before, _, found := strings.Cut(line, "#"); found {
			line = before
		}
		libs = append(libs, strings.Fields(line)...)
	}
	if len(libs) > 0 || c.Opts.Privileged {
		for i, pid := range procPIDs() {
			if i%64 == 0 && c.Err() != nil {
				c.Skip("LD_PRELOAD 进程比对", "超时，已比对的部分进程保留")
				break
			}
			if mappedOdd(procRead(procPath(pid, "maps"), 4<<20), libs) && len(k.PreloadPIDs) < 200 {
				k.PreloadPIDs = append(k.PreloadPIDs, pid)
			}
		}
	}

	if t := textFile("/proc/sys/kernel/tainted", 32); t != "" && t != "0" {
		k.Notes = append(k.Notes, "内核 tainted="+t+"（"+taintMeaning(t)+"）")
	}
	for _, key := range []string{"kernel/kptr_restrict", "kernel/dmesg_restrict", "kernel/modules_disabled"} {
		if v := textFile("/proc/sys/"+key, 32); v != "" {
			k.Notes = append(k.Notes, key+"="+v)
		}
	}
	k.Dmesg = dmesgTail(c, k)
	return ModuleResult("kernel", "kernel.json", k, fs), nil
}

// ordinaryModprobe accepts the modprobe a distribution ships, wherever that
// distribution keeps its binaries (Arch uses /usr/bin, NixOS the store).
func ordinaryModprobe(v string) bool {
	if path.Base(v) != "modprobe" {
		return false
	}
	for _, p := range []string{"/sbin/", "/usr/sbin/", "/usr/bin/", "/bin/", "/usr/local/sbin/", "/usr/local/bin/"} {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	return strings.HasPrefix(v, "/nix/store/")
}

// knownCoreHandler names the crash collectors a distribution ships.
func knownCoreHandler(prog string) bool {
	return HasAny(prog, "apport", "systemd-coredump", "abrt-hook-ccpp", "coredumpctl")
}

// mappedOdd reports whether a process maps a preloaded library, a memfd, or a
// deleted file that lived in a scratch or hidden directory.
func mappedOdd(maps []byte, preload []string) bool {
	for _, line := range linesOf(string(maps)) {
		i := strings.IndexByte(line, '/')
		if i < 0 {
			continue
		}
		p := line[i:]
		if strings.HasPrefix(p, "/memfd:") {
			return true
		}
		if strings.HasSuffix(p, " (deleted)") {
			if q := strings.TrimSuffix(p, " (deleted)"); scratchDir(q) || HiddenLinuxPath(q) {
				return true
			}
		}
		for _, lib := range preload {
			if p == lib || strings.HasSuffix(p, " "+lib) {
				return true
			}
			// A bare soname in ld.so.preload ("libgtk3-nocsd.so.0") shows up
			// in maps as its resolved path.
			if !strings.Contains(lib, "/") && strings.HasSuffix(p, "/"+lib) {
				return true
			}
		}
	}
	return false
}

// taintBits explains the kernel's taint flags in bit order (bit 0 first), as
// the kernel documents them; the higher bits are internal failure markers.
var taintBits = []string{
	"加载了非自由许可证的模块", "模块被强制加载", "CPU 不在 SMP 支持范围", "模块被强制卸载", "发生过机器检查异常",
	"内核报告了损坏的页", "用户或第三方标记了问题", "内核发生过 oops", "ACPI 表被覆盖", "内核发出过警告",
	"加载了 staging 驱动", "应用了固件缺陷的规避措施", "加载了树外构建的模块", "加载了未签名的模块",
	"发生过软锁死", "内核被实时补丁", "附加污点", "结构体随机化已启用",
}

// taintMeaning lists which taint flags are set in the kernel's taint number.
func taintMeaning(t string) string {
	var n int
	if _, err := fmt.Sscanf(t, "%d", &n); err != nil {
		return ""
	}
	var names []string
	for bit := 0; bit < 31; bit++ {
		if n&(1<<bit) == 0 {
			continue
		}
		if bit < len(taintBits) {
			names = append(names, taintBits[bit])
		} else {
			names = append(names, "内部故障位 "+strconv.Itoa(bit))
		}
	}
	return strings.Join(names, "、")
}

// klogReadAll is SYSLOG_ACTION_READ_ALL: the whole kernel ring buffer.
const klogReadAll = 3

// dmesgTail keeps the recent kernel log: the last lines, plus earlier ones
// that speak of modules, taints, crashes or attacks.
func dmesgTail(c *Ctx, k *KernelInfo) []string {
	buf := make([]byte, 256<<10)
	n, err := syscall.Klogctl(klogReadAll, buf)
	if err != nil {
		k.Notes = append(k.Notes, "内核日志不可读（需要 root 或 kernel.dmesg_restrict=0）")
		return nil
	}
	lines := linesOf(string(buf[:n]))
	var interesting, tail []string
	for i, line := range lines {
		switch {
		case i >= len(lines)-10:
			tail = append(tail, Clip(line, 300))
		case reDmesgInteresting.MatchString(line):
			interesting = append(interesting, Clip(line, 300))
		}
	}
	if len(interesting) > 40 {
		interesting = interesting[len(interesting)-40:]
	}
	return Uniq(append(interesting, tail...), 60)
}

var reDmesgInteresting = regexp.MustCompile(`(?i)\b(rootkit|hidden|lkm|module|taint|segfault|oops|bug:|general protection|sync.?flood|out of memory|oom-kill|killed process|audit|apparmor|selinux|denied|exploit|corrupt|backdoor)\b`)

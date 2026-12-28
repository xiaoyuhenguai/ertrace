//go:build windows

package collect

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Permanent WMI event subscriptions are asked from the WMI service through COM.
// Reading the repository file instead only finds the class definitions every
// Windows ships with; the instances are what an attacker leaves behind.
var (
	ole32                 = syscall.NewLazyDLL("ole32.dll")
	oleaut32              = syscall.NewLazyDLL("oleaut32.dll")
	procCoInitializeEx    = ole32.NewProc("CoInitializeEx")
	procCoInitializeSec   = ole32.NewProc("CoInitializeSecurity")
	procCoCreateInstance  = ole32.NewProc("CoCreateInstance")
	procCoSetProxyBlanket = ole32.NewProc("CoSetProxyBlanket")
	procSysAllocString    = oleaut32.NewProc("SysAllocString")
	procSysFreeString     = oleaut32.NewProc("SysFreeString")
	procSysStringLen      = oleaut32.NewProc("SysStringLen")
	procVariantClear      = oleaut32.NewProc("VariantClear")
)

var (
	clsidWbemLocator = syscall.GUID{Data1: 0x4590F811, Data2: 0x1D3A, Data3: 0x11D0, Data4: [8]byte{0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}}
	iidIWbemLocator  = syscall.GUID{Data1: 0xDC12A687, Data2: 0x737F, Data3: 0x11CF, Data4: [8]byte{0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}}
)

// ptrFromUintptr turns a handle returned by a syscall into a pointer. vet
// cannot follow handles held as integers, so the conversion is anchored on a
// real pointer and the anchor's own address cancels out.
//
//go:nocheckptr
func ptrFromUintptr(v uintptr) unsafe.Pointer {
	anchor := unsafe.Pointer(&v)
	return unsafe.Pointer(uintptr(anchor) + (v - uintptr(anchor)))
}

// comCall invokes a COM method by its vtable index and returns its HRESULT.
func comCall(obj unsafe.Pointer, index int, args ...uintptr) uint32 {
	if obj == nil {
		return 0x80004003 // E_POINTER
	}
	vtable := *(*unsafe.Pointer)(obj)
	fn := *(*unsafe.Pointer)(unsafe.Pointer(uintptr(vtable) + uintptr(index)*unsafe.Sizeof(uintptr(0))))
	hr, _, _ := syscall.SyscallN(uintptr(fn), append([]uintptr{uintptr(obj)}, args...)...)
	return uint32(hr)
}

// comRelease drops a reference (IUnknown::Release is vtable slot 2).
func comRelease(obj unsafe.Pointer) {
	if obj != nil {
		comCall(obj, 2)
	}
}

// newBSTR allocates a COM string and returns its pointer.
func newBSTR(s string) unsafe.Pointer {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		return nil
	}
	b, _, _ := procSysAllocString.Call(uintptr(unsafe.Pointer(p)))
	return ptrFromUintptr(b)
}

// bstrToString copies a COM string's contents into a Go string.
func bstrToString(b unsafe.Pointer) string {
	if b == nil {
		return ""
	}
	n, _, _ := procSysStringLen.Call(uintptr(b))
	if n == 0 || n > 1<<20 {
		return ""
	}
	units := unsafe.Slice((*uint16)(b), int(n))
	return syscall.UTF16ToString(units)
}

// wmiConnect returns an IWbemServices pointer for a namespace.
func wmiConnect(namespace string) (unsafe.Pointer, error) {
	// S_FALSE (already initialised) and RPC_E_CHANGED_MODE are both fine here.
	hrInit, _, _ := procCoInitializeEx.Call(0, 0 /*COINIT_MULTITHREADED*/)
	// A local client needs the blanket set explicitly on some builds; a failure
	// (already set, too late) is not fatal.
	hrSec, _, _ := procCoInitializeSec.Call(0, ^uintptr(0), 0, 0, 0, 3 /*RPC_C_IMP_LEVEL_IMPERSONATE*/, 0, 0, 0)
	if os.Getenv("ERTRACE_DEBUG") != "" {
		fmt.Fprintf(os.Stderr, "[debug] wmi: CoInitializeEx=0x%08X CoInitializeSecurity=0x%08X\n", uint32(hrInit), uint32(hrSec))
	}

	var loc unsafe.Pointer
	hr, _, _ := procCoCreateInstance.Call(uintptr(unsafe.Pointer(&clsidWbemLocator)), 0, 1, /*CLSCTX_INPROC_SERVER*/
		uintptr(unsafe.Pointer(&iidIWbemLocator)), uintptr(unsafe.Pointer(&loc)))
	if uint32(hr) != 0 || loc == nil {
		return nil, fmt.Errorf("CoCreateInstance(WbemLocator) 0x%08X", uint32(hr))
	}
	defer comRelease(loc)

	ns := newBSTR(namespace)
	defer procSysFreeString.Call(uintptr(ns))
	var svc unsafe.Pointer
	// IWbemLocator::ConnectServer is vtable slot 3: resource, user, password,
	// locale, security flags, authority, context, out pointer.
	if h := comCall(loc, 3, uintptr(ns), 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&svc))); h != 0 || svc == nil {
		return nil, fmt.Errorf("ConnectServer(%s) 0x%08X", namespace, h)
	}
	// CoSetProxyBlanket(proxy, authnSvc, authzSvc, serverPrincName, authnLevel,
	// impLevel, authInfo, capabilities)
	procCoSetProxyBlanket.Call(uintptr(svc), 10 /*RPC_C_AUTHN_WINNT*/, 0 /*RPC_C_AUTHZ_NONE*/, 0,
		3 /*RPC_C_AUTHN_LEVEL_CALL*/, 3 /*RPC_C_IMP_LEVEL_IMPERSONATE*/, 0, 0)
	return svc, nil
}

// wmiProp reads one property of an object as text.
func wmiProp(obj unsafe.Pointer, name string) string {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return ""
	}
	var v [3]uintptr // VARIANT: vt (2 bytes, padded) and a 16-byte union
	// IWbemClassObject::Get is vtable slot 4.
	if comCall(obj, 4, uintptr(unsafe.Pointer(n)), 0, uintptr(unsafe.Pointer(&v[0])), 0, 0) != 0 {
		return ""
	}
	defer procVariantClear.Call(uintptr(unsafe.Pointer(&v[0])))
	vt := *(*uint16)(unsafe.Pointer(&v[0]))
	union := unsafe.Pointer(&v[1])
	switch vt {
	case 0, 1: // VT_EMPTY, VT_NULL
		return ""
	case 8: // VT_BSTR
		return bstrToString(*(*unsafe.Pointer)(union))
	case 2: // VT_I2
		return strconv.FormatInt(int64(*(*int16)(union)), 10)
	case 3: // VT_I4
		return strconv.FormatInt(int64(*(*int32)(union)), 10)
	case 16: // VT_I1
		return strconv.FormatInt(int64(*(*int8)(union)), 10)
	case 17: // VT_UI1
		return strconv.FormatUint(uint64(*(*uint8)(union)), 10)
	case 18, 19: // VT_UI2, VT_UINT
		return strconv.FormatUint(uint64(*(*uint16)(union)), 10)
	case 20: // VT_I8
		return strconv.FormatInt(*(*int64)(union), 10)
	case 21: // VT_UI8
		return strconv.FormatUint(*(*uint64)(union), 10)
	case 11: // VT_BOOL
		if *(*int16)(union) != 0 {
			return "true"
		}
		return "false"
	}
	return ""
}

// wmiQuery runs a WQL query and returns up to max rows as property maps.
func wmiQuery(svc unsafe.Pointer, query string, props []string, max int) ([]map[string]string, error) {
	wql, q := newBSTR("WQL"), newBSTR(query)
	defer procSysFreeString.Call(uintptr(wql))
	defer procSysFreeString.Call(uintptr(q))
	var en unsafe.Pointer
	// IWbemServices::ExecQuery is vtable slot 20; semisynchronous forward-only.
	if h := comCall(svc, 20, uintptr(wql), uintptr(q), 0x30, 0, uintptr(unsafe.Pointer(&en))); h != 0 || en == nil {
		return nil, fmt.Errorf("ExecQuery(%s) 0x%08X", query, h)
	}
	defer comRelease(en)
	var out []map[string]string
	for len(out) < max {
		var obj unsafe.Pointer
		var got uint32
		// IEnumWbemClassObject::Next is vtable slot 4.
		h := comCall(en, 4, 10000, 1, uintptr(unsafe.Pointer(&obj)), uintptr(unsafe.Pointer(&got)))
		if h != 0 || obj == nil || got == 0 {
			break
		}
		row := make(map[string]string, len(props))
		for _, p := range props {
			row[p] = Clip(wmiProp(obj, p), 4000)
		}
		comRelease(obj)
		out = append(out, row)
	}
	return out, nil
}

// wmiPathName pulls Name="..." out of an object path such as
// CommandLineEventConsumer.Name="update".
func wmiPathName(path string) string {
	const key = `.Name="`
	i := strings.Index(path, key)
	if i < 0 {
		return path
	}
	rest := path[i+len(key):]
	if j := strings.IndexByte(rest, '"'); j >= 0 {
		return rest[:j]
	}
	return rest
}

// wmiSubscriptionsSync lists filters, consumers and their bindings in
// ROOT\subscription.
func wmiSubscriptionsSync() ([]Persist, error) {
	svc, err := wmiConnect(`ROOT\subscription`)
	if err != nil {
		return nil, err
	}
	defer comRelease(svc)
	const max = 64
	classes := []struct {
		name  string
		query string
		props []string
		rows  []map[string]string
		err   error
	}{
		{"filter", "select * from __EventFilter", []string{"Name", "Query", "EventNamespace"}, nil, nil},
		{"binding", "select * from __FilterToConsumerBinding", []string{"Filter", "Consumer"}, nil, nil},
		{"script", "select * from ActiveScriptEventConsumer", []string{"Name", "ScriptingEngine", "ScriptFileName", "ScriptText"}, nil, nil},
		{"command", "select * from CommandLineEventConsumer", []string{"Name", "ExecutablePath", "CommandLineTemplate"}, nil, nil},
		{"logfile", "select * from LogFileEventConsumer", []string{"Name", "Filename", "Text"}, nil, nil},
		{"ntevent", "select * from NTEventLogConsumer", []string{"Name", "SourceName", "EventID", "InsertStringFormat"}, nil, nil},
	}
	byName := map[string]int{}
	var failed []string
	for i := range classes {
		c := &classes[i]
		byName[c.name] = i
		c.rows, c.err = wmiQuery(svc, c.query, c.props, max)
		if c.err != nil {
			failed = append(failed, c.err.Error())
		}
	}
	if os.Getenv("ERTRACE_DEBUG") != "" {
		fmt.Fprintf(os.Stderr, "[debug] wmi: filter=%d binding=%d script=%d command=%d logfile=%d ntevent=%d failed=%q\n",
			len(classes[byName["filter"]].rows), len(classes[byName["binding"]].rows), len(classes[byName["script"]].rows),
			len(classes[byName["command"]].rows), len(classes[byName["logfile"]].rows), len(classes[byName["ntevent"]].rows), failed)
	}
	// A namespace that cannot be read at all must be reported, or "nothing
	// found" would hide it. Single missing classes are normal.
	if classes[byName["filter"]].err != nil && classes[byName["script"]].err != nil && classes[byName["command"]].err != nil {
		return nil, errors.New("WMI 查询被拒绝: " + strings.Join(failed, "; "))
	}
	filters, scripts, commands := classes[byName["filter"]].rows, classes[byName["script"]].rows, classes[byName["command"]].rows

	bound := map[string][]string{} // consumer name -> filter names
	for _, b := range classes[byName["binding"]].rows {
		name := wmiPathName(b["Consumer"])
		bound[name] = append(bound[name], wmiPathName(b["Filter"]))
	}
	var items []Persist
	for _, f := range filters {
		if f["Name"] == "SCM Event Log Filter" { // shipped with Windows
			continue
		}
		items = append(items, Persist{Kind: "wmi_filter", Location: `ROOT\subscription:__EventFilter`,
			Name: f["Name"], Command: f["Query"], State: "namespace=" + f["EventNamespace"]})
	}
	consumer := func(kind, class string, r map[string]string, command, target string) {
		if r["Name"] == "SCM Event Log Consumer" { // the pair of the filter above
			return
		}
		state := "class=" + class + " filters=" + strings.Join(Uniq(bound[r["Name"]], 8), ",")
		items = append(items, Persist{Kind: kind, Location: `ROOT\subscription:` + class,
			Name: r["Name"], Command: command, Target: target, State: state})
	}
	for _, r := range scripts {
		command, target := r["ScriptText"], ""
		if r["ScriptFileName"] != "" {
			command, target = r["ScriptFileName"], resolveSystemPath(r["ScriptFileName"])
		}
		consumer("wmi_consumer", "ActiveScriptEventConsumer", r, command, target)
	}
	for _, r := range commands {
		target := ""
		if r["ExecutablePath"] != "" {
			target = resolveSystemPath(r["ExecutablePath"])
		}
		consumer("wmi_consumer", "CommandLineEventConsumer", r, strings.TrimSpace(r["ExecutablePath"]+" "+r["CommandLineTemplate"]), target)
	}
	for _, r := range classes[byName["logfile"]].rows {
		consumer("wmi_consumer_other", "LogFileEventConsumer", r, strings.TrimSpace(r["Filename"]+" "+r["Text"]), "")
	}
	for _, r := range classes[byName["ntevent"]].rows {
		consumer("wmi_consumer_other", "NTEventLogConsumer", r, strings.TrimSpace(r["SourceName"]+" "+r["EventID"]), "")
	}
	return items, nil
}

// wmiSubscriptions bounds the COM calls in time: a broken WMI service must not
// hang the whole collection.
func wmiSubscriptions() (items []Persist, err error) {
	done := make(chan struct{})
	go func() {
		// COM keeps its state per OS thread and Go moves goroutines between
		// threads after blocking calls, so this goroutine stays on one thread.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(done)
		items, err = wmiSubscriptionsSync()
	}()
	select {
	case <-done:
		return items, err
	case <-time.After(40 * time.Second):
		return nil, errors.New("WMI 服务在 40 秒内未响应")
	}
}

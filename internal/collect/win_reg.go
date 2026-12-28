//go:build windows

package collect

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	advapi32 = syscall.NewLazyDLL("advapi32.dll")

	procRegOpenKeyExW    = advapi32.NewProc("RegOpenKeyExW")
	procRegCloseKey      = advapi32.NewProc("RegCloseKey")
	procRegQueryInfoKeyW = advapi32.NewProc("RegQueryInfoKeyW")
	procRegEnumKeyExW    = advapi32.NewProc("RegEnumKeyExW")
	procRegEnumValueW    = advapi32.NewProc("RegEnumValueW")
	procRegQueryValueExW = advapi32.NewProc("RegQueryValueExW")
	procRegLoadAppKeyW   = advapi32.NewProc("RegLoadAppKeyW")
	procLookupAccountSid = advapi32.NewProc("LookupAccountSidW")
	procAdjustTokenPrivs = advapi32.NewProc("AdjustTokenPrivileges")
	procLookupPrivValueW = advapi32.NewProc("LookupPrivilegeValueW")
)

// Registry access rights, value types and status codes.
const (
	regRead     = 0x20019 // KEY_READ
	regTypeSz   = 1
	regTypeExp  = 2
	regTypeBin  = 3
	regTypeDw   = 4
	regTypeQw   = 11
	errMoreData = 234
	errNoMore   = 259
)

var (
	rootLM syscall.Handle = syscall.HKEY_LOCAL_MACHINE
	rootCU syscall.Handle = syscall.HKEY_CURRENT_USER
	rootUS syscall.Handle = syscall.HKEY_USERS
	rootCR syscall.Handle = syscall.HKEY_CLASSES_ROOT
)

// regRoot splits "HKLM\SOFTWARE\..." into a root handle and the subkey path.
func regRoot(path string) (root syscall.Handle, sub string, ok bool) {
	p := strings.ReplaceAll(path, "/", `\`)
	head, rest := p, ""
	if i := strings.IndexByte(p, '\\'); i >= 0 {
		head, rest = p[:i], p[i+1:]
	}
	switch strings.ToUpper(head) {
	case "HKLM":
		root = rootLM
	case "HKCU":
		root = rootCU
	case "HKU":
		root = rootUS
	case "HKCR":
		root = rootCR
	default:
		return 0, "", false
	}
	return root, rest, true
}

// regKey is an open registry key.
type regKey struct{ h syscall.Handle }

// openRegKey opens a key for reading. A missing key returns an error that
// satisfies errors.Is(err, os.ErrNotExist).
func openRegKey(path string) (*regKey, error) {
	root, sub, ok := regRoot(path)
	if !ok {
		return nil, fmt.Errorf("未知注册表根键: %s", path)
	}
	return openRegUnder(root, sub)
}

func openRegUnder(root syscall.Handle, sub string) (*regKey, error) {
	p, _ := syscall.UTF16PtrFromString(sub)
	var h syscall.Handle
	r, _, _ := procRegOpenKeyExW.Call(uintptr(root), uintptr(unsafe.Pointer(p)), 0, regRead, uintptr(unsafe.Pointer(&h)))
	if r != 0 {
		return nil, syscall.Errno(uint32(r))
	}
	return &regKey{h: h}, nil
}

func (k *regKey) Close() {
	if k != nil && k.h != 0 {
		procRegCloseKey.Call(uintptr(k.h))
		k.h = 0
	}
}

// LastWrite returns when the key (or any of its values) was last modified.
func (k *regKey) LastWrite() time.Time {
	var ft int64
	r, _, _ := procRegQueryInfoKeyW.Call(uintptr(k.h), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&ft)))
	if r != 0 {
		return time.Time{}
	}
	return filetime(ft)
}

// filetime converts a Windows FILETIME to local time.
func filetime(ft int64) time.Time {
	if ft <= 0 {
		return time.Time{}
	}
	return time.Unix(0, (ft-116444736000000000)*100)
}

// Subkeys lists child key names, capped at max.
func (k *regKey) Subkeys(max int) []string {
	out := []string{}
	buf := make([]uint16, 16384) // subkey names can exceed MAX_PATH
	for i := uint32(0); i < uint32(max); i++ {
		var size uint32 = uint32(len(buf))
		r, _, _ := procRegEnumKeyExW.Call(uintptr(k.h), uintptr(i), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, 0, 0, 0)
		if r != 0 {
			break
		}
		out = append(out, syscall.UTF16ToString(buf[:size]))
	}
	return out
}

// regValue is one value under a key.
type regValue struct {
	Name string
	Type uint32
	Data []byte
}

// Str renders the value as text; DWORD/QWORD render as decimal.
func (v regValue) Str() string {
	switch v.Type {
	case regTypeDw:
		if len(v.Data) >= 4 {
			return fmt.Sprintf("%d", binary.LittleEndian.Uint32(v.Data))
		}
	case regTypeQw:
		if len(v.Data) >= 8 {
			return fmt.Sprintf("%d", binary.LittleEndian.Uint64(v.Data))
		}
	}
	return u16Bytes(v.Data)
}

// Dword renders REG_DWORD data (0 when absent).
func (v regValue) Dword() uint32 {
	if v.Type == regTypeDw && len(v.Data) >= 4 {
		return binary.LittleEndian.Uint32(v.Data)
	}
	return 0
}

// IsText reports whether the value holds a string.
func (v regValue) IsText() bool { return v.Type == regTypeSz || v.Type == regTypeExp }

// Values enumerates values under a key, capped at max.
func (k *regKey) Values(max int) []regValue {
	out := []regValue{}
	name := make([]uint16, 16384)
	data := make([]byte, 4096)
	for i := uint32(0); i < uint32(max); i++ {
		var nsize, dsize, vtype = uint32(len(name)), uint32(len(data)), uint32(0)
		r, _, _ := procRegEnumValueW.Call(uintptr(k.h), uintptr(i), uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&nsize)),
			0, uintptr(unsafe.Pointer(&vtype)), uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(&dsize)))
		if uint32(r) == errNoMore {
			break
		}
		var raw []byte
		switch {
		case r == 0:
			raw = append([]byte(nil), data[:dsize]...)
		case uint32(r) == errMoreData && dsize <= 16<<20:
			big := make([]byte, dsize)
			d2 := uint32(len(big))
			r2, _, _ := procRegEnumValueW.Call(uintptr(k.h), uintptr(i), uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&nsize)),
				0, uintptr(unsafe.Pointer(&vtype)), uintptr(unsafe.Pointer(&big[0])), uintptr(unsafe.Pointer(&d2)))
			if r2 != 0 {
				continue
			}
			raw = big[:d2]
		default:
			continue
		}
		out = append(out, regValue{Name: syscall.UTF16ToString(name[:nsize]), Type: vtype, Data: raw})
	}
	return out
}

// Get returns one value by name ("" = the default value).
func (k *regKey) Get(name string) (regValue, bool) {
	p, _ := syscall.UTF16PtrFromString(name)
	var vtype, dsize = uint32(0), uint32(4096)
	buf := make([]byte, dsize)
	r, _, _ := procRegQueryValueExW.Call(uintptr(k.h), uintptr(unsafe.Pointer(p)), 0,
		uintptr(unsafe.Pointer(&vtype)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&dsize)))
	if uint32(r) == errMoreData && dsize <= 16<<20 {
		buf = make([]byte, dsize)
		r, _, _ = procRegQueryValueExW.Call(uintptr(k.h), uintptr(unsafe.Pointer(p)), 0,
			uintptr(unsafe.Pointer(&vtype)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&dsize)))
	}
	if r != 0 {
		return regValue{}, false
	}
	return regValue{Name: name, Type: vtype, Data: append([]byte(nil), buf[:dsize]...)}, true
}

// RegValueText reads one string value; ok is false when key or value is absent.
func RegValueText(path, name string) (string, bool) {
	k, err := openRegKey(path)
	if err != nil {
		return "", false
	}
	defer k.Close()
	v, ok := k.Get(name)
	if !ok {
		return "", false
	}
	return v.Str(), true
}

// u16Bytes decodes UTF-16LE bytes to a string.
func u16Bytes(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	return syscall.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&b[0])), len(b)/2))
}

// utf16Z reads a NUL-terminated UTF-16 string that an API placed inside buf,
// never looking past the end of buf.
func utf16Z(buf []byte, p uintptr, max int) string {
	if p == 0 || len(buf) < 2 {
		return ""
	}
	base := uintptr(unsafe.Pointer(&buf[0]))
	if p < base || (p-base)%2 != 0 {
		return ""
	}
	idx := int((p - base) / 2)
	if idx >= len(buf)/2 {
		return ""
	}
	n := len(buf)/2 - idx
	if n > max {
		n = max
	}
	return syscall.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[idx*2])), n))
}

// LoadAppHive loads a registry hive file read-only for this process only, so
// a copied hive (Amcache, NTUSER.DAT) can be parsed offline.
func LoadAppHive(path string) (*regKey, error) {
	p, _ := syscall.UTF16PtrFromString(path)
	var h syscall.Handle
	r, _, _ := procRegLoadAppKeyW.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&h)), regRead, 1 /*REG_PROCESS_APPKEY*/, 0)
	if r != 0 {
		return nil, syscall.Errno(uint32(r))
	}
	return &regKey{h: h}, nil
}

var sidNameCache = map[string]string{}

// SIDName resolves a SID string to domain\user, with a per-run cache.
func SIDName(sid string) string {
	if n, ok := sidNameCache[sid]; ok {
		return n
	}
	n := lookupAccountSID(sid)
	sidNameCache[sid] = n
	return n
}

var wellKnownSIDs = map[string]string{
	"S-1-5-18": "NT AUTHORITY\\SYSTEM", "S-1-5-19": "NT AUTHORITY\\LOCAL SERVICE",
	"S-1-5-20": "NT AUTHORITY\\NETWORK SERVICE", "S-1-5-32-544": "BUILTIN\\Administrators",
}

func lookupAccountSID(sid string) string {
	if n, ok := wellKnownSIDs[sid]; ok {
		return n
	}
	// Binary SID from string: S-1-AUTH-SA1-SA2-...
	parts := strings.Split(sid, "-")
	if len(parts) < 4 || len(parts) > 16 {
		return sid
	}
	var nums []uint32
	for _, p := range parts[1:] {
		var v uint32
		if _, err := fmt.Sscanf(p, "%d", &v); err != nil {
			return sid
		}
		nums = append(nums, v)
	}
	const maxSub = 15
	count := uint8(0)
	if len(parts)-3 > maxSub {
		count = maxSub
	} else {
		count = uint8(len(parts) - 3)
	}
	raw := make([]byte, 8+int(count)*4)
	raw[0], raw[1] = 1, count
	for i := 0; i < 6; i++ { // identifier authority is 48-bit big-endian
		raw[2+i] = byte(nums[1] >> (8 * (5 - i)))
	}
	for i := 0; i < int(count); i++ {
		binary.LittleEndian.PutUint32(raw[8+i*4:], nums[2+i])
	}
	name, dom := make([]uint16, 256), make([]uint16, 256)
	var nsize, dsize, use = uint32(256), uint32(256), uint32(0)
	r, _, _ := procLookupAccountSid.Call(0, uintptr(unsafe.Pointer(&raw[0])), uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&nsize)),
		uintptr(unsafe.Pointer(&dom[0])), uintptr(unsafe.Pointer(&dsize)), uintptr(unsafe.Pointer(&use)))
	if r == 0 {
		return sid
	}
	u, d := syscall.UTF16ToString(name[:nsize]), syscall.UTF16ToString(dom[:dsize])
	if d != "" {
		return d + `\` + u
	}
	return u
}

// EnableDebugPrivilege lets an elevated process open and read other users'
// processes (needed for command lines of SYSTEM services).
func EnableDebugPrivilege() bool {
	h, _ := syscall.GetCurrentProcess()
	var tok syscall.Token
	if err := syscall.OpenProcessToken(h, 0x0028 /*ADJUST_PRIVILEGES|QUERY*/, &tok); err != nil {
		return false
	}
	defer tok.Close()
	p, _ := syscall.UTF16PtrFromString("SeDebugPrivilege")
	var luid int64
	if r, _, _ := procLookupPrivValueW.Call(0, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&luid))); r == 0 {
		return false
	}
	tp := struct {
		Count uint32
		Luid  int64
		Attr  uint32
	}{1, luid, 2}
	r, _, _ := procAdjustTokenPrivs.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
	return r != 0
}

// sortedKeys is a small helper for deterministic registry output.
func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

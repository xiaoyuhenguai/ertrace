//go:build windows

package collect

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Local accounts through the Net* management API. An added account with
// administrative rights is the most durable way to keep access to a host, so
// every account is listed with its group membership and profile age.
var (
	netapi32            = syscall.NewLazyDLL("netapi32.dll")
	procNetUserEnum     = netapi32.NewProc("NetUserEnum")
	procNetGroupMembers = netapi32.NewProc("NetLocalGroupGetMembers")
	procNetApiFree      = netapi32.NewProc("NetApiBufferFree")
	procLookupAccountNm = advapi32.NewProc("LookupAccountNameW")
)

// USER_INFO usri*_flags bits.
// USER_INFO flags. UF_ACCOUNTDISABLE is 0x0002; 0x0001 is UF_SCRIPT, which
// every normal account carries.
const (
	ufAccountDisable   = 0x0002
	ufPasswdNotreqd    = 0x0020
	ufNormalAccount    = 0x0200
	ufDontExpirePasswd = 0x10000
)

// userInfo1 mirrors USER_INFO_1 (56 bytes on x64).
type userInfo1 struct {
	Name, Password    uintptr
	PasswordAge, Priv uint32
	HomeDir, Comment  uintptr
	Flags, _          uint32
	ScriptPath        uintptr
}

// userInfo2 mirrors USER_INFO_2 (152 bytes on x64): USER_INFO_1 followed by
// the full name, logon times and account-expiry fields.
type userInfo2 struct {
	userInfo1
	AuthFlags, _                              uint32
	FullName, UsrComment, Parms, Workstations uintptr
	LastLogon, LastLogoff, AcctExpires        uint32
	MaxStorage, UnitsPerWeek, _               uint32
	LogonHours                                uintptr
	BadPwCount, NumLogons                     uint32
	LogonServer                               uintptr
	CountryCode, CodePage                     uint32
}

// adminMember mirrors LOCALGROUP_MEMBERS_INFO_2.
type adminMember struct {
	SID   uintptr
	Usage uint32
	_     uint32
	Name  uintptr
}

func ptrBool(b bool) *bool { return &b }

func hasFlag(flags []string, f string) bool {
	for _, x := range flags {
		if x == f {
			return true
		}
	}
	return false
}

// u16At reads a NUL-terminated UTF-16 string that an API returned a pointer
// to, one unit at a time so nothing beyond the terminator is touched.
func u16At(p uintptr, max int) string {
	if p == 0 {
		return ""
	}
	units := make([]uint16, 0, 64)
	for i := 0; i < max; i++ {
		u := *(*uint16)(ptrFromUintptr(p + uintptr(i)*2))
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	return syscall.UTF16ToString(units)
}

// adminMembers lists the local Administrators group, keyed by account name
// and by domain\name (both lowercased).
func adminMembers() map[string]bool {
	name := SIDName("S-1-5-32-544") // BUILTIN\Administrators, in the host's language
	if i := strings.LastIndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil
	}
	var buf uintptr
	var read, total uint32
	r, _, _ := procNetGroupMembers.Call(0, uintptr(unsafe.Pointer(p)), 2, uintptr(unsafe.Pointer(&buf)),
		^uintptr(0) /*MAX_PREFERRED_LENGTH*/, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), 0)
	if r != 0 || buf == 0 || read == 0 || read > 2000 {
		return nil
	}
	defer procNetApiFree.Call(buf)
	out := map[string]bool{}
	for _, m := range unsafe.Slice((*adminMember)(ptrFromUintptr(buf)), int(read)) {
		full := u16At(m.Name, 256)
		out[strings.ToLower(full)] = true
		if i := strings.LastIndexByte(full, '\\'); i >= 0 {
			out[strings.ToLower(full[i+1:])] = true
		}
	}
	return out
}

// accountSID looks up a local account's SID.
func accountSID(name string) string {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return ""
	}
	// (system, account, sid, sid size, domain, domain size, name use): the
	// last three are outputs and must be pointers even when unused.
	var n, dn, use uint32
	procLookupAccountNm.Call(0, uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&n)),
		0, uintptr(unsafe.Pointer(&dn)), uintptr(unsafe.Pointer(&use)))
	if n == 0 || n > 1024 {
		return ""
	}
	buf := make([]byte, n)
	var domain [256]uint16
	dn = uint32(len(domain))
	if r, _, _ := procLookupAccountNm.Call(0, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)),
		uintptr(unsafe.Pointer(&domain[0])), uintptr(unsafe.Pointer(&dn)), uintptr(unsafe.Pointer(&use))); r == 0 {
		return ""
	}
	return sidText(buf, uintptr(unsafe.Pointer(&buf[0])))
}

// profileDirs maps a profile SID to its directory.
func profileDirs() map[string]string {
	out := map[string]string{}
	k, err := openRegKey(`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`)
	if err != nil {
		return out
	}
	defer k.Close()
	for _, sid := range k.Subkeys(80) {
		sk, err := openRegKey(`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\` + sid)
		if err != nil {
			continue
		}
		v, ok := sk.Get("ProfileImagePath")
		sk.Close()
		if !ok {
			continue
		}
		p := strings.TrimPrefix(expandEnv(v.Str()), `\??\`)
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			out[sid] = p
		}
	}
	return out
}

// enumUsers lists normal local accounts and reports the information level it
// got; the caller releases the buffer with NetApiBufferFree.
func enumUsers() (buf uintptr, level, read uint32) {
	for _, lvl := range []uint32{2, 1} {
		var total uint32
		r, _, _ := procNetUserEnum.Call(0, uintptr(lvl), 2 /*FILTER_NORMAL_ACCOUNT*/, uintptr(unsafe.Pointer(&buf)),
			^uintptr(0) /*MAX_PREFERRED_LENGTH*/, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), 0)
		if r == 0 && buf != 0 && read > 0 {
			return buf, lvl, read
		}
		if buf != 0 {
			procNetApiFree.Call(buf)
			buf, read = 0, 0
		}
	}
	return 0, 0, 0
}

// CollectAccounts lists local accounts, their administrative membership and
// the automatic-logon configuration.
func CollectAccounts(c *Ctx) (*Result, error) {
	out := &Accounts{AdminGroup: SIDName("S-1-5-32-544")}
	admins, profiles := adminMembers(), profileDirs()
	var findings []Finding

	// Level 2 carries the logon times; a host that refuses it still answers at level 1.
	buf, level, read := enumUsers()
	if buf == 0 {
		c.Skip("本地账号", "NetUserEnum 未返回账号")
	} else {
		defer procNetApiFree.Call(buf)
		if read > 5000 {
			read = 5000
		}
		stride := unsafe.Sizeof(userInfo2{})
		if level == 1 {
			stride = unsafe.Sizeof(userInfo1{})
		}
		for i := uintptr(0); i < uintptr(read); i++ {
			var u userInfo2
			if level == 1 {
				u.userInfo1 = *(*userInfo1)(ptrFromUintptr(buf + i*stride))
			} else {
				u = *(*userInfo2)(ptrFromUintptr(buf + i*stride))
			}
			name := u16At(u.Name, 256)
			if name == "" {
				continue
			}
			sid := accountSID(name)
			acct := Account{Name: name, FullName: u16At(u.FullName, 256), SID: sid, Home: u16At(u.HomeDir, 260),
				Shell: u16At(u.ScriptPath, 260), Enabled: ptrBool(u.Flags&ufAccountDisable == 0), Admin: admins[strings.ToLower(name)]}
			if dir, ok := profiles[sid]; ok {
				if acct.Home == "" {
					acct.Home = dir
				}
				if st, err := os.Stat(dir); err == nil {
					acct.Created = TimePtr(createTime(st))
				}
			}
			if u.LastLogon != 0 {
				acct.LastLogon = TimePtr(time.Unix(int64(u.LastLogon), 0))
			}
			// The built-in Administrator (RID 500) and the Guest (RID 501) ship with odd defaults.
			rid := sid[strings.LastIndexByte(sid, '-')+1:]
			normal := u.Flags&ufNormalAccount != 0 && rid != "500" && rid != "501"
			if normal && u.Flags&ufPasswdNotreqd != 0 {
				acct.Flags = append(acct.Flags, "password_not_required")
			}
			if strings.HasSuffix(name, "$") {
				acct.Flags = append(acct.Flags, "dollar_suffixed")
			}
			if acct.Admin && u.Flags&ufDontExpirePasswd != 0 {
				acct.Flags = append(acct.Flags, "admin_password_never_expires")
			}
			if acct.Created != nil && c.InWindow(*acct.Created) {
				acct.Flags = append(acct.Flags, "created_recent")
				if acct.Admin {
					acct.Flags = append(acct.Flags, "new_admin_account")
				}
			}
			if acct.Admin {
				out.Admins = append(out.Admins, name)
			}
			out.Items = append(out.Items, acct)
		}
	}

	for i := range out.Items {
		a := &out.Items[i]
		var sev Severity
		switch {
		case hasFlag(a.Flags, "dollar_suffixed"):
			sev = SevHigh
		case hasFlag(a.Flags, "new_admin_account"):
			sev = SevHigh
		case hasFlag(a.Flags, "created_recent"):
			sev = SevMedium
		default:
			continue
		}
		enabled := "启用"
		if a.Enabled != nil && !*a.Enabled {
			enabled = "禁用"
		}
		admin := "普通"
		if a.Admin {
			admin = "管理员"
		}
		findings = append(findings, Finding{Category: CatPersistence, Title: "可疑账号: " + a.Name, Severity: sev, Confidence: ConfHigh,
			Detail:   fmt.Sprintf("本地账号 %s (%s, %s权限, SID %s), 特征 %s", a.Name, enabled, admin, a.SID, strings.Join(a.Flags, ",")),
			Subjects: []string{"account:" + a.Name}, Time: a.Created})
	}

	// Automatic logon hands every local user the account's password.
	wl := `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
	if k, err := openRegKey(wl); err == nil {
		auto, _ := k.Get("AutoAdminLogon")
		user, _ := k.Get("DefaultUserName")
		pwd, _ := k.Get("DefaultPassword")
		if auto.Str() == "1" {
			detail := fmt.Sprintf("Winlogon AutoAdminLogon=1，开机自动以 %s 登录", user.Str())
			sev := SevLow
			if strings.TrimSpace(pwd.Str()) != "" {
				detail += "，且 DefaultPassword 以明文保存在注册表中"
				sev = SevMedium
			}
			findings = append(findings, Finding{Category: CatCredential, Title: "启用了开机自动登录", Severity: sev, Confidence: ConfHigh, Detail: detail})
		}
		k.Close()
	}
	return ModuleResult("accounts", "accounts.json", out, findings), nil
}

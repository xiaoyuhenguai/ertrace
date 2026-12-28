//go:build windows

package collect

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"ertrace/internal/platform"
)

var (
	wintrust = syscall.NewLazyDLL("wintrust.dll")
	crypt32  = syscall.NewLazyDLL("crypt32.dll")

	procWinVerifyTrust   = wintrust.NewProc("WinVerifyTrust")
	procCryptQueryObject = crypt32.NewProc("CryptQueryObject")
	procCertGetNameStrW  = crypt32.NewProc("CertGetNameStringW")
	procCertFreeCertCtx  = crypt32.NewProc("CertFreeCertificateContext")
	procCertCloseStore   = crypt32.NewProc("CertCloseStore")
)

// WINTRUST_ACTION_GENERIC_VERIFY_V2: {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
var actionGenericVerifyV2 = syscall.GUID{
	Data1: 0x00AAC56B, Data2: 0xCD44, Data3: 0x11D0,
	Data4: [8]byte{0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE},
}

// WinTrustFileInfo and WinTrustData mirror the Win32 structs on x64.
type winTrustFileInfo struct {
	CbStruct       uint32
	_              uint32
	PcwszFilePath  uintptr
	HFile          uintptr
	PgKnownSubject uintptr
}

type winTrustData struct {
	CbStruct           uint32
	_                  uint32
	PolicyCallbackData uintptr
	SIPClientData      uintptr
	UIChoice           uint32
	RevocationChecks   uint32
	UnionChoice        uint32
	_                  uint32
	PFile              uintptr
	StateAction        uint32
	_                  uint32
	StateData          uintptr
	URLReference       uintptr
	ProvFlags          uint32
	UIContext          uint32
	SignatureSettings  uintptr
}

const (
	wtdUINone            = 2
	wtdRevokeNone        = 0
	wtdChoiceFile        = 1
	wtdStateActionVerify = 1
	wtdStateActionClose  = 2
	// WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_SAFER_FLAG:
	// never touch the network, use only the local certificate cache.
	wtdProvFlags = 0x00000010 | 0x00001000 | 0x00000100

	certQueryObjectFile          = 1          // CERT_QUERY_OBJECT_FILE
	certQueryContentPkcs7        = 0x00000080 // CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED
	certQueryFormatBinary        = 0x00000002 // CERT_QUERY_FORMAT_FLAG_BINARY
	certNameSimpleDisplay        = 4          // CERT_NAME_SIMPLE_DISPLAY_TYPE
	trustENoSignature     uint32 = 0x800B0100
)

// trustStatusNames maps WinVerifyTrust results to short labels.
var trustStatusNames = map[uint32]string{
	0x800B0100: "无签名",
	0x800B0101: "证书已过期",
	0x800B0109: "证书链不受信任",
	0x800B010A: "证书链不完整",
	0x800B010C: "证书已被吊销",
	0x800B0111: "证书被明确拒绝",
	0x800B0110: "被安全策略禁止",
	0x800B0009: "缺少系统组件",
	0x80096010: "文件签名后已被修改",
	0x800B0004: "没有用于验证的签名",
}

var (
	sigMu    sync.Mutex
	sigCache = map[string][2]string{}
)

// Signature returns {status, signer} for a file, cached per path. signer is
// the certificate subject's display name (empty for catalog-signed files).
func Signature(path string) (status, signer string) {
	sigMu.Lock()
	if v, ok := sigCache[path]; ok {
		sigMu.Unlock()
		return v[0], v[1]
	}
	sigMu.Unlock()
	status, signer = signatureUncached(path)
	sigMu.Lock()
	sigCache[path] = [2]string{status, signer}
	sigMu.Unlock()
	return status, signer
}

func signatureUncached(path string) (status, signer string) {
	if st, err := os.Stat(path); err != nil || st.IsDir() {
		return SigUnknown, ""
	}
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return SigUnknown, ""
	}
	var wtfi winTrustFileInfo
	wtfi.CbStruct = uint32(unsafe.Sizeof(wtfi))
	wtfi.PcwszFilePath = uintptr(unsafe.Pointer(p))

	var wtd winTrustData
	full := uint32(unsafe.Sizeof(wtd))
	wtd.CbStruct = full
	if platform.BuildNumber() != 0 && platform.BuildNumber() < 9200 {
		wtd.CbStruct = full - 8 // Windows 7 has no pSignatureSettings member
	}
	wtd.UIChoice = wtdUINone
	wtd.RevocationChecks = wtdRevokeNone
	wtd.UnionChoice = wtdChoiceFile
	wtd.PFile = uintptr(unsafe.Pointer(&wtfi))
	wtd.ProvFlags = wtdProvFlags
	wtd.StateAction = wtdStateActionVerify
	hr, _, _ := procWinVerifyTrust.Call(0, uintptr(unsafe.Pointer(&actionGenericVerifyV2)), uintptr(unsafe.Pointer(&wtd)))
	code := uint32(int32(uint32(hr)))
	// Free the state WinVerifyTrust allocated.
	wtd.StateAction = wtdStateActionClose
	procWinVerifyTrust.Call(0, uintptr(unsafe.Pointer(&actionGenericVerifyV2)), uintptr(unsafe.Pointer(&wtd)))

	switch code {
	case 0:
		status = SigOK
		if signer = certSigner(path); signer == "" {
			status = SigCatalog
		}
	case trustENoSignature:
		status = SigUnsigned
	case 0x80096010:
		status = SigModified
	default:
		status = SigUntrusted
		if _, known := trustStatusNames[code]; !known {
			trustStatusNames[code] = fmt.Sprintf("校验失败(0x%08X)", code)
		}
		signer = trustStatusNames[code]
	}
	return status, signer
}

// certSigner extracts the embedded Authenticode certificate's display name.
func certSigner(path string) string {
	p, _ := syscall.UTF16PtrFromString(path)
	var enc, ctype, ftype uint32
	var store syscall.Handle
	var ctx uintptr
	r, _, _ := procCryptQueryObject.Call(certQueryObjectFile, uintptr(unsafe.Pointer(p)),
		certQueryContentPkcs7, certQueryFormatBinary, 0,
		uintptr(unsafe.Pointer(&enc)), uintptr(unsafe.Pointer(&ctype)), uintptr(unsafe.Pointer(&ftype)),
		uintptr(unsafe.Pointer(&store)), 0, uintptr(unsafe.Pointer(&ctx)))
	if r == 0 {
		return ""
	}
	if ctx != 0 {
		defer procCertFreeCertCtx.Call(ctx)
	}
	if store != 0 {
		defer procCertCloseStore.Call(uintptr(store), 0)
	}
	buf := make([]uint16, 512)
	n, _, _ := procCertGetNameStrW.Call(ctx, certNameSimpleDisplay, 0, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || n > uintptr(len(buf)) {
		return ""
	}
	return syscall.UTF16ToString(buf[:int(n)-1])
}

// Microsoft signers that vouch for a binary as part of the platform.
var msSigners = []string{"microsoft windows", "microsoft corporation", "microsoft dynamic code publisher", "microsoft windows publisher", "microsoft windows hardware compatibility publisher", "microsoft windows third party component ca", "microsoft time-stamp service", "microsoft root certificate", "windows hardware quality labs"}

// IsMicrosoftSigner reports whether the signer is a Microsoft platform cert.
func IsMicrosoftSigner(signer string) bool {
	ls := strings.ToLower(signer)
	for _, m := range msSigners {
		if strings.HasPrefix(ls, m) {
			return true
		}
	}
	return false
}

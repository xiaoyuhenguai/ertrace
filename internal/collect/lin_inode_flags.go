//go:build linux

package collect

import (
	"os"
	"syscall"
	"unsafe"
)

// FS_IOC_GETFLAGS as defined by linux/fs.h: _IOR('f', 1, long).
const fsIOCGetFlags = 0x80086601

// Linux inode flags (linux/fs.h).
const (
	fsImmutableFlag = 0x00000010
	fsAppendFlag    = 0x00000020
)

// inodeFlags returns the Linux inode flags of a path, or 0 when the file
// cannot be opened or the filesystem does not support them.
func inodeFlags(path string) uint32 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	var flags uint32
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), fsIOCGetFlags, uintptr(unsafe.Pointer(&flags)))
	if errno != 0 {
		return 0
	}
	return flags
}

// immutableFile reports whether the path carries the immutable or append-only
// attribute (chattr +i / +a). Attackers set it on account files so that the
// administrator cannot change them or clean up after them.
func immutableFile(path string) (immutable, appendOnly bool) {
	fl := inodeFlags(path)
	return fl&fsImmutableFlag != 0, fl&fsAppendFlag != 0
}

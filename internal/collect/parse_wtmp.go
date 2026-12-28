package collect

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"
)

// wtmpLayout describes where a utmp record keeps its fields. The 384-byte form
// is what glibc lays out on x86_64, i386 and arm32 (which define
// __WORDSIZE_TIME64_COMPAT32); the 400-byte form is aarch64, riscv64 and the
// other 64-bit targets without it, where ut_session and ut_tv are 8 bytes.
type wtmpLayout struct {
	size, line, user, host, sec, usec, addr int
}

var wtmpLayouts = []wtmpLayout{
	{384, 8, 44, 76, 340, 344, 348},
	{400, 8, 44, 76, 344, 352, 360},
}

var wtmpDefault = wtmpLayouts[0]

// utmp record types we care about. RUN_LVL (1), the value boot records had in
// the first draft, is the run-level marker and is skipped.
const (
	utBootTime     = 2
	utLoginProcess = 6
	utUserProcess  = 7
)

// wtmpProbe picks the layout whose first records carry a plausible type and
// timestamp. It returns the 384-byte layout when neither matches.
func wtmpProbe(b []byte) wtmpLayout {
	for _, l := range wtmpLayouts {
		ok := 0
		for off := 0; ok < 2 && off+l.size <= len(b); off += l.size {
			typ := int(int16(binary.LittleEndian.Uint16(b[off:])))
			sec := binary.LittleEndian.Uint32(b[off+l.sec:])
			if typ >= 0 && typ <= 9 && sec > 1_400_000_000 && sec < 1_900_000_000 {
				ok++
			} else {
				break
			}
		}
		if ok == 2 {
			return l
		}
		if ok == 1 && len(b) < 2*l.size {
			return l
		}
	}
	return wtmpDefault
}

// wtmpRecSizeOf probes a wtmp-family file's record size from its head, so a
// caller that wants an aligned tail seek can learn it before reading.
func wtmpRecSizeOf(f *os.File) int {
	b := make([]byte, 1024)
	if n, err := f.ReadAt(b, 0); err == nil || n > 0 {
		return wtmpProbe(b[:n]).size
	}
	return wtmpDefault.size
}

// WtmpEntry is one decoded wtmp/btmp record.
type WtmpEntry struct {
	Type int
	User string
	Line string
	Host string
	Addr string
	Time time.Time
}

// ParseWTMP decodes a wtmp/btmp/utmp stream (fixed-size little-endian records)
// and calls fn for the login, failed-login and boot records. The record size
// is detected from the stream itself, so the same binary reads a glibc x86_64
// and an aarch64 accounting file. A truncated trailing record (a crash
// mid-write) ends the stream silently.
func ParseWTMP(r io.Reader, fn func(WtmpEntry) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	l := wtmpDefault
	if head, err := br.Peek(1024); err == nil {
		l = wtmpProbe(head)
	}
	rec := make([]byte, l.size)
	for {
		if _, err := io.ReadFull(br, rec); err != nil {
			return nil
		}
		typ := int(int16(binary.LittleEndian.Uint16(rec[0:])))
		if typ != utUserProcess && typ != utBootTime && typ != utLoginProcess {
			continue
		}
		e := WtmpEntry{
			Type: typ,
			Line: cstring(rec[l.line : l.line+32]),
			User: cstring(rec[l.user : l.user+32]),
			Host: cstring(rec[l.host : l.host+256]),
			Time: time.Unix(int64(binary.LittleEndian.Uint32(rec[l.sec:])), int64(binary.LittleEndian.Uint32(rec[l.usec:]))*1000),
			Addr: wtmpAddr(rec[l.addr : l.addr+16]),
		}
		if e.User == "" && e.Host == "" && e.Addr == "" && typ != utBootTime {
			continue
		}
		if err := fn(e); err != nil {
			return err
		}
	}
}

func cstring(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return strings.TrimSpace(string(b))
}

func wtmpAddr(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	var addr netip.Addr
	if bytes.Equal(b[4:], make([]byte, 12)) {
		addr = netip.AddrFrom4([4]byte{b[0], b[1], b[2], b[3]})
	} else {
		var a [16]byte
		copy(a[:], b)
		addr = netip.AddrFrom16(a).Unmap()
	}
	if !addr.IsValid() || addr.IsUnspecified() {
		return ""
	}
	return addr.String()
}

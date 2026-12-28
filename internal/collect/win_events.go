//go:build windows

package collect

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"ertrace/internal/evtx"
)

var procGetACP = kernel32.NewProc("GetACP")

// ansiReader converts bytes in the Windows ANSI code page to UTF-8 while they
// pass through. wevtutil writes its XML in that code page (GBK on a Chinese
// system), so the stream is not UTF-8 even though it is XML.
type ansiReader struct {
	r   io.Reader
	cp  uint32
	buf []byte // read but not yet decoded
	out []byte // decoded and ready to hand out
	eof bool
}

func newANSIReader(r io.Reader) *ansiReader {
	cp, _, _ := procGetACP.Call()
	return &ansiReader{r: r, cp: uint32(cp)}
}

// wideLen reports how many UTF-16 units a strict conversion of b needs, or 0
// when b is not valid text in the code page.
func (a *ansiReader) wideLen(b []byte) uintptr {
	n, _, _ := procMultiByteToWideChar.Call(uintptr(a.cp), 0x8, /*MB_ERR_INVALID_CHARS*/
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0, 0)
	return n
}

func (a *ansiReader) Read(p []byte) (int, error) {
	for len(a.out) == 0 {
		if !a.eof && len(a.buf) < 64<<10 {
			tmp := make([]byte, 64<<10)
			n, err := a.r.Read(tmp)
			a.buf = append(a.buf, tmp[:n]...)
			if err == io.EOF {
				a.eof = true
			} else if err != nil {
				return 0, err
			}
			continue
		}
		if len(a.buf) == 0 {
			return 0, io.EOF
		}
		// Take the longest valid prefix: a multi-byte character may be split at the end.
		n, size := len(a.buf), uintptr(0)
		for n > 0 {
			if size = a.wideLen(a.buf[:n]); size > 0 || n == 1 {
				break
			}
			n--
		}
		if size == 0 { // not text at all: drop the byte and carry on
			a.out = append(a.out, 0xEF, 0xBF, 0xBD)
			a.buf = a.buf[1:]
			continue
		}
		wide := make([]uint16, size)
		procMultiByteToWideChar.Call(uintptr(a.cp), 0x8, uintptr(unsafe.Pointer(&a.buf[0])), uintptr(n),
			uintptr(unsafe.Pointer(&wide[0])), size)
		a.out = append(a.out, string(utf16.Decode(wide))...)
		a.buf = append(a.buf[:0], a.buf[n:]...)
	}
	n := copy(p, a.out)
	a.out = a.out[n:]
	return n, nil
}

// runQuery starts a command and hands its stdout to fn as a UTF-8 byte
// stream. wevtutil prints every record on one endless line, so its output
// must be parsed as XML rather than read line by line.
func runQuery(ctx context.Context, name string, args []string, fn func(r io.Reader) error) error {
	cmd := exec.CommandContext(ctx, name, args...)
	hideWindow(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr := &boundedBuf{max: 4096}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	parseErr := fn(newANSIReader(stdout))
	if parseErr != nil && cmd.Process != nil {
		cmd.Process.Kill()
	}
	io.Copy(io.Discard, io.LimitReader(stdout, 1<<20))
	waitErr := cmd.Wait()
	if parseErr != nil {
		return parseErr
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if waitErr != nil {
		return fmt.Errorf("%s 退出异常: %v %s", filepath.Base(name), waitErr, strings.Join(strings.Fields(decodeOEM(stderr.buf)), " "))
	}
	return nil
}

// channelPresent reports whether a channel has a log file on this host. A
// channel that was never enabled leaves no file behind; the file name is the
// channel name with "/" written as "%4".
func channelPresent(name string) bool {
	file := strings.ReplaceAll(name, "/", "%4") + ".evtx"
	_, err := os.Stat(filepath.Join(SystemRoot(), "System32", "winevt", "Logs", file))
	return err == nil
}

// CollectEvents queries the Windows event logs through wevtutil (the only
// child process ertrace starts) and streams every record through the
// normaliser: records go to disk as JSON lines, while only counts and the few
// that matter stay in memory.
func CollectEvents(c *Ctx) (*Result, error) {
	in, err := newEventIngest(c)
	if err != nil {
		return nil, err
	}
	sum := in.sum
	var windowMs int64
	if !c.Window.IsZero() {
		windowMs = time.Since(c.Window).Milliseconds()
	}
	tool := SystemTool("wevtutil.exe")
	for _, spec := range WinChannels() {
		if c.Err() != nil {
			break
		}
		stat := ChanStat{Name: spec.Name}
		before := in.ew.Dropped
		// A channel the host never had (Sysmon, optional roles) is not a gap in
		// the collection, so it is noted without being counted as one.
		if !channelPresent(spec.Name) {
			stat.Error = "通道不存在"
			sum.Sources = append(sum.Sources, stat)
			continue
		}
		var err error
		if c.Opts.NativeEvtx {
			err = nativeEvents(c, spec, func(raw *rawEvent) {
				if ev := NormalizeWinEvent(raw, SIDName); ev != nil {
					in.add(&stat, ev)
				}
			})
		} else {
			err = runQuery(c, tool, []string{"qe", spec.Name, "/q:" + spec.XPath(windowMs), "/f:RenderedXml", "/rd:true",
				"/c:" + strconv.Itoa(spec.Cap)}, func(r io.Reader) error {
				return ParseWinEventStream(r, func(raw *rawEvent) error {
					if ev := NormalizeWinEvent(raw, SIDName); ev != nil {
						in.add(&stat, ev)
					}
					return nil
				})
			})
		}
		stat.Dropped = in.ew.Dropped - before
		if err != nil {
			stat.Error = ErrText(err)
			c.Skip("事件日志 "+spec.Name, ErrText(err))
		}
		sum.Sources = append(sum.Sources, stat)
	}
	in.finish()

	// Raw logs only on request: the model cannot read them and they are large.
	if c.Opts.RawEvtx {
		seen := map[string]bool{}
		for _, spec := range WinChannels() {
			if seen[spec.Name] {
				continue
			}
			seen[spec.Name] = true
			src := filepath.Join(SystemRoot(), "System32", "winevt", "Logs", spec.Name+".evtx")
			if st, err := os.Stat(src); err != nil {
				continue // channel not present on this host
			} else if st.Size() > 256<<20 {
				c.Skip("原始事件日志 "+spec.Name, "超过 256MB")
				continue
			}
			dst := filepath.Join(c.Root, "raw", ChannelTag(spec.Name)+".evtx")
			if _, _, err := SaveTail(c, src, dst, 256<<20); err != nil {
				os.Remove(dst)
				c.Skip("原始事件日志 "+spec.Name, ErrText(err))
			}
		}
	}

	return ModuleResult("events", "events.json", sum, findingsFromAlerts(in.alert)), nil
}

// nativeEvents reads one channel straight from its .evtx file without starting
// wevtutil. Each record is rendered to <Event> XML by the evtx package and
// handed to the same normaliser as the wevtutil path.
func nativeEvents(c *Ctx, spec ChanSpec, emit func(*rawEvent)) error {
	file := strings.ReplaceAll(spec.Name, "/", "%4") + ".evtx"
	path := filepath.Join(SystemRoot(), "System32", "winevt", "Logs", file)
	kept := 0
	return evtx.ParseFile(path, func(ev *evtx.Event) error {
		if c.Err() != nil {
			return evtx.ErrStop
		}
		var raw *rawEvent
		if err := ParseWinEventStream(bytes.NewReader(ev.XML), func(r *rawEvent) error {
			raw = r
			return nil
		}); err != nil || raw == nil {
			return nil
		}
		if !eventIDWanted(spec.IDs, raw.EventID) {
			return nil
		}
		// The only extra XPath predicate in WinChannels: NTLM failures with a
		// non-zero error code.
		if spec.Filter != "" && raw.EventID == 4776 {
			if code := raw.val("Error Code"); code == "0x0" || code == "0" {
				return nil
			}
		}
		emit(raw)
		kept++
		if kept >= spec.Cap {
			return evtx.ErrStop
		}
		return nil
	})
}

func eventIDWanted(ids []int, id int) bool {
	if len(ids) == 0 {
		return true
	}
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

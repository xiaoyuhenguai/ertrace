// Package evtx is a dependency-free reader for Windows Event Log (.evtx)
// files. It decodes each record's Binary XML (templates, substitutions and
// names) into ordinary <Event> XML so ertrace can read event logs directly,
// without starting wevtutil.
//
// Only what the collector needs is implemented: record iteration, BinXML
// rendering and the value types the event templates use. Corrupt or truncated
// chunks and records are skipped rather than aborting the whole file.
package evtx

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// ErrStop may be returned by the callback to stop parsing early.
var ErrStop = errors.New("evtx: stop")

// Event is one decoded event-log record. XML is valid only for the duration of
// the callback; copy it to keep it.
type Event struct {
	Time     time.Time
	RecordID uint64
	XML      []byte
}

const (
	chunkSize = 65536
	// NT FILETIME epoch offset in 100ns ticks between 1601 and 1970.
	filetimeEpoch = 116444736000000000
)

// ParseFile streams every record of the EVTX file at path to fn. Records that
// cannot be decoded are skipped silently; fn's ErrStop ends the walk cleanly.
func ParseFile(path string, fn func(*Event) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	return parse(f, st.Size(), fn)
}

// ParseBytes parses an in-memory EVTX image. Useful in tests.
func ParseBytes(data []byte, fn func(*Event) error) error {
	return parse(strings.NewReader(string(data)), int64(len(data)), fn)
}

func parse(r io.ReaderAt, size int64, fn func(*Event) error) error {
	if size < 4096 {
		return fmt.Errorf("evtx: file too small")
	}
	hdr := make([]byte, 4096)
	if _, err := r.ReadAt(hdr, 0); err != nil {
		return err
	}
	if string(hdr[:8]) != "ElfFile\x00" {
		return fmt.Errorf("evtx: bad file signature %q", hdr[:8])
	}
	chunk := make([]byte, chunkSize)
	for off := int64(4096); off+512 <= size; off += chunkSize {
		n, err := r.ReadAt(chunk, off)
		if err != nil && err != io.EOF {
			return err
		}
		if n < 512 {
			break
		}
		buf := chunk[:n]
		if string(buf[:8]) != "ElfChnk\x00" {
			break // zero padding or end of data
		}
		if err := parseChunk(buf, fn); err != nil {
			if errors.Is(err, ErrStop) {
				return nil
			}
			return err
		}
	}
	return nil
}

func parseChunk(ch []byte, fn func(*Event) error) error {
	free := 65536
	if v := int(le32(ch[0x30:])); v >= 512 && v <= len(ch) {
		free = v
	}
	if free > len(ch) {
		free = len(ch)
	}
	p := &bxp{chunk: ch}
	for pos := 512; pos+28 <= free; {
		if le32(ch[pos:]) != 0x00002a2a {
			break
		}
		size := int(le32(ch[pos+4:]))
		if size < 28 || pos+size > len(ch) {
			break
		}
		recID := le64(ch[pos+8:])
		ft := le64(ch[pos+16:])
		p.out = p.out[:0]
		if err := p.renderFragment(pos+24, pos+size-4); err == nil && len(p.out) > 0 {
			ev := &Event{Time: filetime(ft), RecordID: recID, XML: p.out}
			if err := fn(ev); err != nil {
				return err
			}
		}
		pos += size
	}
	return nil
}

// bxp renders BinXML from one chunk. All offsets are chunk-relative, matching
// the on-disk name and template references.
type bxp struct {
	chunk []byte
	out   []byte
}

// templateVal is one substitution value of a template instance.
type templateVal struct {
	typ  byte
	off  int
	size int
}

func (p *bxp) renderFragment(start, end int) error {
	return p.renderBody(start, end, nil)
}

// renderBody renders a fragment or template body: optional fragment header,
// then tokens until EOF or end. vals are the active substitutions.
func (p *bxp) renderBody(start, end int, vals []templateVal) error {
	if start < 0 || end > len(p.chunk) || start >= end {
		return fmt.Errorf("evtx: range out of bounds")
	}
	pos := start
	if p.chunk[pos] == 0x0f && pos+4 <= end {
		pos += 4
	}
	for pos < end {
		b := p.chunk[pos]
		switch b & 0x0f {
		case 0x00:
			return nil
		case 0x01:
			np, err := p.element(pos, end, vals)
			if err != nil || np <= pos {
				return err
			}
			pos = np
		case 0x0c:
			np, err := p.templateInstance(pos, end)
			if err != nil || np <= pos {
				return err
			}
			pos = np
		case 0x05:
			np := p.valueText(pos, true)
			if np <= pos {
				return fmt.Errorf("evtx: bad value token at %#x", pos)
			}
			pos = np
		case 0x0d, 0x0e:
			np := p.substitution(pos, vals, false)
			if np <= pos {
				return fmt.Errorf("evtx: bad substitution at %#x", pos)
			}
			pos = np
		case 0x04:
			pos++
		default:
			return fmt.Errorf("evtx: unexpected token %#x at %#x", b, pos)
		}
	}
	return nil
}

// element renders an OpenStartElement token and everything up to its end tag.
func (p *bxp) element(pos, end int, vals []templateVal) (int, error) {
	token := p.chunk[pos]
	if token&0x0f != 0x01 {
		return pos, fmt.Errorf("evtx: not an element at %#x", pos)
	}
	if pos+11 > end {
		return pos, fmt.Errorf("evtx: element header truncated at %#x", pos)
	}
	// token(1) + dependency id(2) + data size(4) + name offset(4)
	nameOff := int(le32(p.chunk[pos+7:]))
	pos += 11
	if nameOff == pos {
		pos = p.skipName(pos, end)
	}
	name := p.nameAt(nameOff)
	if name == "" {
		return pos, fmt.Errorf("evtx: empty element name at %#x", pos)
	}
	p.out = append(p.out, '<')
	p.out = append(p.out, name...)

	if token&0x40 != 0 {
		if pos+4 > len(p.chunk) {
			return pos, fmt.Errorf("evtx: attribute list truncated")
		}
		attrSize := int(le32(p.chunk[pos:]))
		pos += 4
		attrEnd := pos + attrSize
		if attrEnd > len(p.chunk) || attrEnd > end {
			attrEnd = min(len(p.chunk), end)
		}
		for pos < attrEnd {
			t := p.chunk[pos] & 0x0f
			if t == 0x06 || t == 0x46 {
				np, err := p.attribute(pos, attrEnd, vals)
				if err != nil || np <= pos {
					return pos, err
				}
				pos = np
				continue
			}
			pos++
		}
		pos = attrEnd
	}

	if pos >= len(p.chunk) {
		p.out = append(p.out, '>', '<', '/', '>')
		return pos, nil
	}
	switch p.chunk[pos] {
	case 0x03: // close empty element
		pos++
		p.out = append(p.out, '/', '>')
		return pos, nil
	case 0x02: // close start element
		pos++
		p.out = append(p.out, '>')
	default:
		// Some writers omit the close-start token; treat as open.
		p.out = append(p.out, '>')
	}
	for pos < end {
		b := p.chunk[pos]
		switch b & 0x0f {
		case 0x00:
			pos++
			p.out = append(p.out, '<', '/')
			p.out = append(p.out, name...)
			p.out = append(p.out, '>')
			return pos, nil
		case 0x04:
			pos++
			p.out = append(p.out, '<', '/')
			p.out = append(p.out, name...)
			p.out = append(p.out, '>')
			return pos, nil
		case 0x01:
			np, err := p.element(pos, end, vals)
			if err != nil || np <= pos {
				return pos, err
			}
			pos = np
		case 0x05:
			np := p.valueText(pos, true)
			if np <= pos {
				return pos, fmt.Errorf("evtx: bad value token")
			}
			pos = np
		case 0x0d, 0x0e:
			np := p.substitution(pos, vals, false)
			if np <= pos {
				return pos, fmt.Errorf("evtx: bad substitution")
			}
			pos = np
		case 0x0c:
			np, err := p.templateInstance(pos, end)
			if err != nil || np <= pos {
				return pos, err
			}
			pos = np
		case 0x08: // character reference
			if pos+3 > end {
				return end, nil
			}
			p.out = append(p.out, '&', '#')
			p.out = strconv.AppendInt(p.out, int64(le16(p.chunk[pos+1:])), 10)
			pos += 3
		case 0x09: // entity reference
			if pos+5 > end {
				return end, nil
			}
			noff := int(le32(p.chunk[pos+1:]))
			ent := p.nameAt(noff)
			if ent == "" {
				ent = "amp"
			}
			p.out = append(p.out, '&')
			p.out = append(p.out, ent...)
			p.out = append(p.out, ';')
			pos += 5
		case 0x07: // CDATA: not used by event templates
			pos++
		default:
			pos++
		}
	}
	p.out = append(p.out, '<', '/')
	p.out = append(p.out, name...)
	p.out = append(p.out, '>')
	return pos, nil
}

// attribute renders one Attribute token (including its name string).
func (p *bxp) attribute(pos, end int, vals []templateVal) (int, error) {
	if pos+5 > end {
		return end, fmt.Errorf("evtx: attribute truncated")
	}
	pos++ // token
	nameOff := int(le32(p.chunk[pos:]))
	pos += 4
	if nameOff == pos {
		pos = p.skipName(pos, end)
	}
	name := p.nameAt(nameOff)
	p.out = append(p.out, ' ')
	p.out = append(p.out, name...)
	p.out = append(p.out, '=', '"')
	for pos < end {
		b := p.chunk[pos]
		t := b & 0x0f
		if t == 0x06 || t == 0x46 {
			break
		}
		switch t {
		case 0x05:
			np := p.valueText(pos, true)
			if np <= pos {
				return pos, fmt.Errorf("evtx: bad attribute value")
			}
			pos = np
		case 0x0d, 0x0e:
			np := p.substitution(pos, vals, true)
			if np <= pos {
				return pos, fmt.Errorf("evtx: bad attribute substitution")
			}
			pos = np
		case 0x08:
			if pos+3 > end {
				pos = end
				break
			}
			pos += 3
		case 0x09:
			if pos+5 > end {
				pos = end
				break
			}
			pos += 5
		default:
			pos = end
		}
	}
	p.out = append(p.out, '"')
	return pos, nil
}

// valueText renders a literal Value token: token, type, char count, UTF-16.
func (p *bxp) valueText(pos int, escape bool) int {
	if pos+4 > len(p.chunk) {
		return len(p.chunk)
	}
	n := int(le16(p.chunk[pos+2:]))
	start := pos + 4
	if start+2*n > len(p.chunk) {
		return len(p.chunk)
	}
	s := trimNul(utf16le(p.chunk[start : start+2*n]))
	if escape {
		p.out = appendEscaped(p.out, s)
	} else {
		p.out = append(p.out, s...)
	}
	return start + 2*n
}

// substitution renders a Normal (0x0d) or Optional (0x0e) substitution token:
// token(1), identifier(2), value type(1).
func (p *bxp) substitution(pos int, vals []templateVal, inAttr bool) int {
	if pos+4 > len(p.chunk) {
		return len(p.chunk)
	}
	idx := int(le16(p.chunk[pos+1:]))
	pos += 4
	if idx >= len(vals) {
		return pos
	}
	v := vals[idx]
	if v.off < 0 || v.off+v.size > len(p.chunk) {
		return pos
	}
	if v.typ == 0x21 { // nested BinXML fragment
		_ = p.renderFragment(v.off, v.off+v.size)
		return pos
	}
	s := decodeValue(v.typ, p.chunk[v.off:v.off+v.size])
	if inAttr {
		p.out = appendEscaped(p.out, s)
	} else {
		p.out = appendEscaped(p.out, s)
	}
	return pos
}

// templateInstance handles token 0x0c: token, version(1), template id(4),
// definition offset(4), optional inline definition, then value array.
func (p *bxp) templateInstance(pos, end int) (int, error) {
	if pos+10 > end {
		return pos, fmt.Errorf("evtx: template instance truncated at %#x", pos)
	}
	defOff := int(le32(p.chunk[pos+6:]))
	pos += 10
	if defOff <= 0 || defOff+24 > len(p.chunk) {
		return pos, fmt.Errorf("evtx: bad template offset %#x", defOff)
	}
	dataSize := int(le32(p.chunk[defOff+20:]))
	bodyStart := defOff + 24
	bodyEnd := bodyStart + dataSize
	if dataSize < 4 || bodyEnd > len(p.chunk) {
		return pos, fmt.Errorf("evtx: bad template size %d", dataSize)
	}
	if defOff == pos {
		pos = bodyEnd // inline definition: values follow it
	}
	if pos+4 > end {
		return pos, fmt.Errorf("evtx: template values truncated")
	}
	n := int(le32(p.chunk[pos:]))
	pos += 4
	if n < 0 || n > 4096 || pos+4*n > end {
		return pos, fmt.Errorf("evtx: bad template value count %d", n)
	}
	vals := make([]templateVal, n)
	dp := pos + 4*n
	for i := 0; i < n; i++ {
		size := int(le16(p.chunk[pos+4*i:]))
		typ := p.chunk[pos+4*i+2]
		if dp+size > end || size < 0 {
			return pos, fmt.Errorf("evtx: template value out of bounds")
		}
		vals[i] = templateVal{typ: typ, off: dp, size: size}
		dp += size
	}
	pos = dp
	if err := p.renderBody(bodyStart, bodyEnd, vals); err != nil {
		return pos, err
	}
	return pos, nil
}

func (p *bxp) skipName(pos, end int) int {
	if pos+8 > end {
		return end
	}
	n := int(le16(p.chunk[pos+6:]))
	next := pos + 10 + 2*n
	if next > end {
		return end
	}
	return next
}

func (p *bxp) nameAt(off int) string {
	if off <= 0 || off+8 > len(p.chunk) {
		return ""
	}
	n := int(le16(p.chunk[off+6:]))
	if n <= 0 || n > 512 || off+8+2*n > len(p.chunk) {
		return ""
	}
	return trimNul(utf16le(p.chunk[off+8 : off+8+2*n]))
}

// ---------------------------------------------------------------------------
// Value decoding

func decodeValue(typ byte, b []byte) string {
	if len(b) == 0 {
		return ""
	}
	switch typ {
	case 0x00:
		return ""
	case 0x01:
		return trimNul(utf16le(b))
	case 0x02:
		return strings.TrimRight(string(b), "\x00")
	case 0x03:
		return strconv.FormatInt(int64(int8(b[0])), 10)
	case 0x04:
		return strconv.FormatUint(uint64(b[0]), 10)
	case 0x05:
		if len(b) >= 2 {
			return strconv.FormatInt(int64(int16(le16(b))), 10)
		}
	case 0x06:
		if len(b) >= 2 {
			return strconv.FormatUint(uint64(le16(b)), 10)
		}
	case 0x07:
		if len(b) >= 4 {
			return strconv.FormatInt(int64(int32(le32(b))), 10)
		}
	case 0x08:
		if len(b) >= 4 {
			return strconv.FormatUint(uint64(le32(b)), 10)
		}
	case 0x09:
		if len(b) >= 8 {
			return strconv.FormatInt(int64(le64(b)), 10)
		}
	case 0x0a:
		if len(b) >= 8 {
			return strconv.FormatUint(le64(b), 10)
		}
	case 0x0b:
		if len(b) >= 4 {
			return strconv.FormatFloat(float64(math.Float32frombits(le32(b))), 'g', -1, 32)
		}
	case 0x0c:
		if len(b) >= 8 {
			return strconv.FormatFloat(math.Float64frombits(le64(b)), 'g', -1, 64)
		}
	case 0x0d:
		for _, x := range b {
			if x != 0 {
				return "true"
			}
		}
		return "false"
	case 0x0e:
		return hex.EncodeToString(b)
	case 0x0f:
		return guidString(b)
	case 0x10:
		if len(b) >= 8 {
			return strconv.FormatUint(le64(b), 10)
		}
		if len(b) >= 4 {
			return strconv.FormatUint(uint64(le32(b)), 10)
		}
	case 0x11:
		if len(b) >= 8 {
			return filetime(le64(b)).Format(time.RFC3339Nano)
		}
	case 0x12:
		if len(b) >= 16 {
			return systemTime(b)
		}
	case 0x13:
		return sidString(b)
	case 0x14:
		if len(b) >= 4 {
			return "0x" + strconv.FormatUint(uint64(le32(b)), 16)
		}
	case 0x15:
		if len(b) >= 8 {
			return "0x" + strconv.FormatUint(le64(b), 16)
		}
	}
	if typ&0x80 != 0 {
		return decodeArray(typ&0x7f, b)
	}
	return hex.EncodeToString(b)
}

func decodeArray(base byte, b []byte) string {
	switch base {
	case 0x01: // UTF-16 strings separated by NUL
		var out []string
		var cur []uint16
		for i := 0; i+1 < len(b); i += 2 {
			u := binary.LittleEndian.Uint16(b[i:])
			if u == 0 {
				if len(cur) > 0 {
					out = append(out, string(utf16.Decode(cur)))
					cur = nil
				}
				continue
			}
			cur = append(cur, u)
		}
		if len(cur) > 0 {
			out = append(out, string(utf16.Decode(cur)))
		}
		return strings.Join(out, " ")
	case 0x02:
		return strings.Join(strings.Split(strings.TrimRight(string(b), "\x00"), "\x00"), " ")
	}
	// Numeric arrays: render each element space-separated.
	width := map[byte]int{0x03: 1, 0x04: 1, 0x05: 2, 0x06: 2, 0x07: 4, 0x08: 4, 0x09: 8, 0x0a: 8, 0x0f: 16, 0x11: 8, 0x14: 4, 0x15: 8}[base]
	if width == 0 {
		return hex.EncodeToString(b)
	}
	var parts []string
	for i := 0; i+width <= len(b); i += width {
		parts = append(parts, decodeValue(base, b[i:i+width]))
	}
	return strings.Join(parts, " ")
}

func guidString(b []byte) string {
	if len(b) < 16 {
		return hex.EncodeToString(b)
	}
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		le32(b[0:]), le16(b[4:]), le16(b[6:]),
		b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

func sidString(b []byte) string {
	if len(b) < 8 {
		return hex.EncodeToString(b)
	}
	rev, count := b[0], int(b[1])
	if 8+4*count > len(b) {
		return hex.EncodeToString(b)
	}
	var auth uint64
	for i := 2; i < 8; i++ {
		auth = auth<<8 | uint64(b[i])
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "S-%d-%d", rev, auth)
	for i := 0; i < count; i++ {
		fmt.Fprintf(&sb, "-%d", le32(b[8+4*i:]))
	}
	return sb.String()
}

func systemTime(b []byte) string {
	u := func(i int) int { return int(le16(b[2*i:])) }
	return fmt.Sprintf("%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
		u(0), u(1), u(3), u(4), u(5), u(6), u(7))
}

func filetime(ft uint64) time.Time {
	if ft == 0 {
		return time.Time{}
	}
	d := int64(ft) - filetimeEpoch
	if d < 0 {
		return time.Unix(0, 0).UTC()
	}
	return time.Unix(d/10_000_000, (d%10_000_000)*100).UTC()
}

// ---------------------------------------------------------------------------
// Small helpers

func le16(b []byte) uint16 { return binary.LittleEndian.Uint16(b) }
func le32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }
func le64(b []byte) uint64 { return binary.LittleEndian.Uint64(b) }

func utf16le(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:]))
	}
	return string(utf16.Decode(u))
}

func trimNul(s string) string {
	return strings.TrimRight(s, "\x00")
}

// appendEscaped appends s as XML text/attribute content, escaping markup and
// dropping control characters XML 1.0 does not allow.
func appendEscaped(dst []byte, s string) []byte {
	for _, r := range s {
		switch r {
		case '&':
			dst = append(dst, "&amp;"...)
		case '<':
			dst = append(dst, "&lt;"...)
		case '>':
			dst = append(dst, "&gt;"...)
		case '"':
			dst = append(dst, "&quot;"...)
		case '\t', '\n', '\r':
			dst = append(dst, byte(r))
		default:
			if r < 0x20 || r == 0x7f {
				continue
			}
			dst = append(dst, string(r)...)
		}
	}
	return dst
}

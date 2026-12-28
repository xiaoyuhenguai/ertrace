package collect

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

var (
	ErrTooLarge   = errors.New("file exceeds size limit")
	ErrNotRegular = errors.New("not a regular file")
	errStopWalk   = errors.New("stop walk")
)

// MaxLine caps how much of one over-long log line is kept in memory.
const MaxLine = 1 << 20

// ForEachLine calls fn for every line of r. The line slice is only valid during
// the call and is capped at MaxLine bytes, so a pathological log can not grow
// the heap. It returns when fn fails or ctx is cancelled.
func ForEachLine(ctx context.Context, r io.Reader, fn func(line []byte) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	var acc []byte
	overflow := false
	flush := func(tail []byte) error {
		if acc != nil {
			if room := MaxLine - len(acc); room > 0 {
				if len(tail) > room {
					tail = tail[:room]
					overflow = true
				}
				acc = append(acc, tail...)
			} else {
				overflow = true
			}
			tail = acc
		}
		for len(tail) > 0 && (tail[len(tail)-1] == '\n' || tail[len(tail)-1] == '\r') {
			tail = tail[:len(tail)-1]
		}
		if len(tail) == 0 && acc == nil {
			return nil
		}
		if overflow {
			tail = append(tail, " …[line truncated]"...)
		}
		err := fn(tail)
		acc = acc[:0]
		overflow = false
		return err
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		chunk, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if len(acc) < MaxLine {
				if room := MaxLine - len(acc); len(chunk) > room {
					chunk = chunk[:room]
					overflow = true
				}
				acc = append(acc, chunk...)
			} else {
				overflow = true
			}
			continue
		}
		if e := flush(chunk); e != nil {
			return e
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// fillTail reads r to its end keeping only the last len(buf) bytes. It returns
// the number of retained bytes and how many were dropped, so memory is bounded
// by the caller's buffer no matter how large the stream is.
func fillTail(ctx context.Context, r io.Reader, buf []byte) (n int, dropped int64, err error) {
	for {
		if n == len(buf) {
			half := len(buf) / 2
			copy(buf, buf[n-half:n]) // keep the newest half of what was read
			dropped += int64(half)
			n = half
		}
		m, e := r.Read(buf[n:])
		n += m
		if e != nil {
			if errors.Is(e, io.EOF) {
				return n, dropped, nil
			}
			return n, dropped, e
		}
		if ctx.Err() != nil {
			return n, dropped, ctx.Err()
		}
	}
}

// regular opens path only if it is a plain file: os.Open on a FIFO with no
// writer blocks forever, and the check has to happen before the open.
func regular(path string) (os.FileInfo, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	return st, nil
}

// TailLines streams the last maxBytes of a plain or gzip file, line by line.
// Plain files are seeked to the tail (constant memory); gzip files are
// decompressed sequentially into a ring capped at maxBytes. It reports the
// compressed size on disk and whether older data was cut off. maxBytes <= 0
// falls back to the default tail.
func TailLines(ctx context.Context, path string, maxBytes int64, fn func(line []byte) error) (size int64, truncated bool, err error) {
	st, err := regular(path)
	if err != nil {
		return 0, false, err
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, false, err
	}
	defer f.Close()
	if maxBytes <= 0 {
		maxBytes = 20 << 20
	}
	size = st.Size()
	var r io.Reader = f
	var skipFirst bool
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return size, false, err
		}
		defer zr.Close()
		buf := make([]byte, maxBytes)
		n, dropped, err := fillTail(ctx, zr, buf)
		if err != nil && n == 0 {
			return size, dropped > 0, err
		}
		r = bytes.NewReader(buf[:n])
		truncated, skipFirst = dropped > 0, dropped > 0
	} else if size > maxBytes {
		if _, err := f.Seek(size-maxBytes, io.SeekStart); err != nil {
			return size, false, err
		}
		truncated, skipFirst = true, true
	}
	if skipFirst {
		// Drop the partial first line that the tail cut through.
		br := bufio.NewReaderSize(r, 64<<10)
		if _, err := br.ReadBytes('\n'); err != nil && !errors.Is(err, io.EOF) {
			return size, truncated, nil
		}
		r = br
	}
	err = ForEachLine(ctx, r, fn)
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		return size, truncated, err
	}
	return size, truncated, nil
}

// ReadFileCap reads at most max bytes of a regular file; max <= 0 reads 1 MiB.
func ReadFileCap(path string, max int64) ([]byte, error) {
	if _, err := regular(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if max <= 0 {
		max = 1 << 20
	}
	if st, err := f.Stat(); err == nil && st.Size() > max {
		return nil, ErrTooLarge
	}
	return io.ReadAll(io.LimitReader(f, max))
}

// HashFile returns the hex SHA-256 of a file, refusing files larger than maxBytes (0 = any).
func HashFile(path string, maxBytes int64) (string, error) {
	if _, err := regular(path); err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if maxBytes > 0 {
		if st, err := f.Stat(); err == nil && st.Size() > maxBytes {
			return "", ErrTooLarge
		}
	}
	h := sha256.New()
	if _, err := io.CopyBuffer(h, f, make([]byte, 256<<10)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// WalkOpts bounds WalkTree.
type WalkOpts struct {
	Depth      int                               // levels below root; -1 = unlimited
	MaxEntries int                               // stop after this many entries
	SkipDir    func(path string, depth int) bool // return true to prune
}

// WalkTree walks a directory in small batches, never following symlinks or
// reparse points, calling fn for every non-directory entry. It stops at
// MaxEntries or when ctx is done and reports whether the walk was complete.
// The root itself is followed if it is a symlink; entries below are not.
// fn may return errStopWalk to end the walk early (still "complete").
func WalkTree(ctx context.Context, root string, opts WalkOpts, fn func(path string, d os.DirEntry) error) (entries int, complete bool, err error) {
	type item struct {
		path  string
		depth int
	}
	st, err := os.Stat(root)
	if err != nil {
		return 0, false, err
	}
	if !st.IsDir() {
		d := fileDirEntry{info: st, name: filepath.Base(root)}
		return 1, true, fn(root, d)
	}
	stack := []item{{root, 0}}
	complete = true
walk:
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		f, err := os.Open(it.path)
		if err != nil {
			continue
		}
		for {
			if ctx.Err() != nil {
				f.Close()
				complete = false
				break walk
			}
			batch, rerr := f.ReadDir(256)
			for _, d := range batch {
				entries++
				if opts.MaxEntries > 0 && entries > opts.MaxEntries {
					complete = false
					f.Close()
					break walk
				}
				typ := d.Type()
				if typ&os.ModeSymlink != 0 || typ&os.ModeIrregular != 0 {
					continue // junctions, cloud placeholders, symlinks
				}
				p := filepath.Join(it.path, d.Name())
				if typ.IsDir() {
					if (opts.Depth < 0 || it.depth < opts.Depth) && (opts.SkipDir == nil || !opts.SkipDir(p, it.depth+1)) {
						stack = append(stack, item{p, it.depth + 1})
					}
					continue
				}
				if e := fn(p, d); e != nil {
					f.Close()
					if errors.Is(e, errStopWalk) {
						return entries, true, nil
					}
					return entries, false, e
				}
			}
			if rerr != nil {
				break
			}
		}
		f.Close()
	}
	return entries, complete, nil
}

// fileDirEntry adapts an FileInfo to DirEntry for single-file roots.
type fileDirEntry struct {
	info os.FileInfo
	name string
}

func (d fileDirEntry) Name() string               { return d.name }
func (d fileDirEntry) IsDir() bool                { return d.info.IsDir() }
func (d fileDirEntry) Type() os.FileMode          { return d.info.Mode().Type() }
func (d fileDirEntry) Info() (os.FileInfo, error) { return d.info, nil }

// DirNames lists up to max names in a directory.
func DirNames(path string, max int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	for len(out) < max {
		batch, err := f.ReadDir(256)
		for _, d := range batch {
			out = append(out, d.Name())
			if len(out) >= max {
				break
			}
		}
		if err != nil {
			return out, nil
		}
	}
	return out, nil
}

// FileTimes returns an entry's last-modified time and, when the OS has it, its
// creation time (Windows) or inode change time (Linux).
func FileTimes(d os.DirEntry) (mtime, ctime time.Time) {
	info, err := d.Info()
	if err != nil {
		return time.Time{}, time.Time{}
	}
	return info.ModTime(), createTime(info)
}

// RunStream runs a command with stdout piped and feeds each line to fn. stderr
// is kept (bounded) for error reporting; the command is killed when ctx ends or
// fn returns an error. Partial output already delivered is kept by the caller.
func RunStream(ctx context.Context, name string, args []string, fn func(line []byte) error) error {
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
	lineErr := ForEachLine(ctx, stdout, fn)
	if lineErr != nil {
		if cmd.Process != nil {
			cmd.Process.Kill()
		}
	}
	io.Copy(io.Discard, io.LimitReader(stdout, 1<<20))
	waitErr := cmd.Wait()
	if lineErr != nil {
		return lineErr
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if waitErr != nil {
		return fmt.Errorf("%s 退出异常: %v %s", filepath.Base(name), waitErr, strings.TrimSpace(stderr.String()))
	}
	return nil
}

type boundedBuf struct {
	buf []byte
	max int
}

func (b *boundedBuf) Write(p []byte) (int, error) {
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.max {
		b.buf = b.buf[len(b.buf)-b.max:]
	}
	return len(p), nil
}

func (b *boundedBuf) String() string { return string(b.buf) }

// LogTail is a bounded tail of a text file handed to the report.
type LogTail struct {
	Path      string
	Size      int64
	Truncated bool
}

// SaveTail copies the last maxBytes of a log file into the work directory for
// the evidence package, returning what was saved. Nothing is held in memory
// beyond one copy buffer.
func SaveTail(ctx context.Context, src, dst string, maxBytes int64) (w int64, truncated bool, err error) {
	st, err := regular(src)
	if err != nil {
		return 0, false, err
	}
	f, err := os.Open(src)
	if err != nil {
		return 0, false, err
	}
	defer f.Close()
	if maxBytes <= 0 {
		maxBytes = 20 << 20
	}
	start := int64(0)
	if st.Size() > maxBytes {
		start = st.Size() - maxBytes
		truncated = true
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			return 0, false, err
		}
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return 0, false, err
	}
	out, err := os.Create(dst)
	if err != nil {
		return 0, false, err
	}
	defer func() {
		out.Sync()
		out.Close()
	}()
	w, err = io.CopyBuffer(out, f, make([]byte, 256<<10))
	return w, truncated, err
}

package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Options controls a collection run. Values come from flags, environment and
// config.json; see the cli package for precedence.
type Options struct {
	OutDir       string
	Days         int           // analysis window in days; 0 = unlimited
	LogMB        int           // bytes of tail kept per text log
	BudgetMB     int           // uncompressed size budget of the zip
	RawEvtx      bool          // also export raw Windows event logs
	NativeEvtx   bool          // parse .evtx files directly instead of calling wevtutil
	Timeout      time.Duration // overall collection budget
	ScanSeconds  int           // per-module file-system walk budget
	IOCFile      string
	IgnoreFile   string
	ExtraLogDirs []string
	Keep         bool
	Quiet        bool
	Privileged   bool // running as administrator / root

	IOCs *IOCs // loaded from IOCFile by the cli package

	// Ignore is the parsed IgnoreFile: one glob or substring per line.
	Ignore []string
}

// WindowStart is the earliest time the analysis cares about; zero means no limit.
func (o *Options) WindowStart() time.Time {
	if o.Days <= 0 {
		return time.Time{}
	}
	return time.Now().Add(-time.Duration(o.Days) * 24 * time.Hour)
}

// Collector is one bounded unit of evidence gathering.
type Collector struct {
	Name    string
	Timeout time.Duration
	Run     func(*Ctx) (*Result, error)
}

// Logger prints progress lines prefixed by elapsed seconds.
type Logger struct {
	t0    time.Time
	W     io.Writer
	Quiet bool
}

func NewLogger(w io.Writer) *Logger { return &Logger{t0: time.Now(), W: w} }

func (l *Logger) Step(format string, a ...any) {
	if l == nil || l.Quiet || l.W == nil {
		return
	}
	fmt.Fprintf(l.W, "[%5.1fs] %s\n", time.Since(l.t0).Seconds(), fmt.Sprintf(format, a...))
}

func (l *Logger) Warn(format string, a ...any) { l.Step("警告: "+format, a...) }

// Ctx is handed to every collector: its deadline, the run options, the work
// directory and a place to record what could not be collected.
type Ctx struct {
	context.Context
	Opts   *Options
	Root   string // work directory; everything created here ends up in the zip
	Log    *Logger
	Module string
	Window time.Time

	skipped []Skip
	files   []io.WriteCloser
}

func NewCtx(parent context.Context, opts *Options, root string, log *Logger) *Ctx {
	return &Ctx{Context: parent, Opts: opts, Root: root, Log: log, Window: opts.WindowStart()}
}

func (c *Ctx) Skip(item, reason string) {
	c.skipped = append(c.skipped, Skip{Module: c.Module, Item: item, Reason: reason})
}

// Fail records why an item could not be collected, translating common errors.
func (c *Ctx) Fail(item string, err error) {
	if err == nil {
		return
	}
	c.Skip(item, ErrText(err))
}

func (c *Ctx) Skips() []Skip { return c.skipped }

func (c *Ctx) InWindow(t time.Time) bool { return c.Window.IsZero() || !t.Before(c.Window) }

// Create makes a file inside the work directory; it is closed when the collector returns.
func (c *Ctx) Create(rel string) (io.WriteCloser, error) {
	p := filepath.Join(c.Root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return nil, err
	}
	f, err := os.Create(p)
	if err != nil {
		return nil, err
	}
	c.files = append(c.files, f)
	return f, nil
}

// WriteJSON writes a value into the work directory as JSON.
func (c *Ctx) WriteJSON(rel string, v any, indent bool) error {
	w, err := c.Create(rel)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if indent {
		enc.SetIndent("", " ")
	}
	return enc.Encode(v)
}

// Close closes any files the collector left open.
func (c *Ctx) Close() {
	for _, f := range c.files {
		f.Close()
	}
	c.files = nil
}

// ErrText renders an error for the skipped-items list in the report.
func ErrText(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "超时，已保留超时前取得的部分结果"
	case errors.Is(err, os.ErrPermission):
		return "权限不足（建议以管理员/root 运行）"
	case errors.Is(err, os.ErrNotExist):
		return "不存在"
	case errors.Is(err, ErrTooLarge):
		return "超过大小上限，已跳过"
	case errors.Is(err, ErrNotRegular):
		return "不是普通文件"
	}
	s := err.Error()
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// ModuleResult assembles a collector's result, stamping module and ids on findings.
func ModuleResult(module, file string, data any, findings []Finding) *Result {
	for i := range findings {
		findings[i].Module = module
		if findings[i].Confidence == "" {
			findings[i].Confidence = ConfMedium
		}
	}
	return &Result{Module: module, File: file, Data: data, Findings: findings}
}

// Lower contains-case-insensitive substring test.
func Has(s, sub string) bool { return strings.Contains(strings.ToLower(s), strings.ToLower(sub)) }

// HasAny reports whether s contains any of the substrings, case-insensitively.
func HasAny(s string, subs ...string) bool {
	ls := strings.ToLower(s)
	for _, sub := range subs {
		if strings.Contains(ls, strings.ToLower(sub)) {
			return true
		}
	}
	return false
}

// Clip shortens s to n runes, appending an ellipsis marker when it had to cut.
func Clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// Cut on a rune boundary.
	cut := n
	for cut > 0 && !utf8Start(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

// Uniq returns s with duplicates removed, preserving order, capped at max items.
func Uniq(s []string, max int) []string {
	seen := make(map[string]bool, len(s))
	out := s[:0]
	for _, v := range s {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
		if max > 0 && len(out) >= max {
			break
		}
	}
	return out
}

// AppendBounded appends v to list unless it already contains v or the list is full.
func AppendBounded(list []string, v string, max int) []string {
	if v == "" || len(list) >= max {
		return list
	}
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

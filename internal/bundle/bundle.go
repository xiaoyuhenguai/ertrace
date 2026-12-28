// Package bundle packs the work directory into a zip with a size budget and a
// manifest of hashes. Everything is streamed: a 10 GB log costs disk, not memory.
package bundle

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"ertrace/internal/collect"
)

// Entry describes one file inside the package.
type Entry struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Omitted records a file left out because of the size budget.
type Omitted struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	Reason string `json:"reason"`
}

// Manifest lists the package contents and how the run went.
type Manifest struct {
	Tool       string         `json:"tool"`
	Version    string         `json:"version"`
	Generated  time.Time      `json:"generated_at"`
	Host       string         `json:"host"`
	OS         string         `json:"os"`
	Privileged bool           `json:"privileged"`
	Params     map[string]any `json:"params,omitempty"`
	Modules    []string       `json:"modules,omitempty"` // collectors that actually ran
	PeakMemMB  float64        `json:"peak_mem_mb"`
	Files      []Entry        `json:"files"`
	Omitted    []Omitted      `json:"omitted,omitempty"`
	Skipped    []collect.Skip `json:"skipped_items,omitempty"`
}

// priority keeps evidence the reader needs first inside the budget.
func priority(name string) int {
	top := filepath.Base(name)
	switch {
	case top == "report.md", top == "summary.json", top == "manifest.json", top == "analysis.json":
		return 0
	case strings.HasPrefix(name, "findings"):
		return 1
	case strings.HasPrefix(name, "logs"):
		return 2
	}
	return 3
}

// Build zips every file under dir into zipPath, honouring an uncompressed
// budget. Lower-priority files that do not fit are recorded as omitted instead
// of being added. Each file's SHA-256 is computed while it is copied.
func Build(ctx context.Context, dir, zipPath string, budget int64, manifest *Manifest) error {
	type file struct {
		path string
		name string
		size int64
	}
	var files []file
	root := filepath.Clean(dir)
	_, _, err := collect.WalkTree(ctx, root, collect.WalkOpts{Depth: -1, MaxEntries: 20000}, func(path string, d os.DirEntry) error {
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		files = append(files, file{path: path, name: filepath.ToSlash(rel), size: info.Size()})
		return nil
	})
	if err != nil {
		return err
	}
	sort.SliceStable(files, func(i, j int) bool {
		pi, pj := priority(files[i].name), priority(files[j].name)
		return pi < pj || (pi == pj && files[i].name < files[j].name)
	})

	f, err := os.Create(zipPath)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	buf := make([]byte, 256<<10)
	manifest.Files = manifest.Files[:0]
	manifest.Omitted = nil
	var used int64
	for _, fe := range files {
		if ctx.Err() != nil {
			break
		}
		if budget > 0 && used+fe.size > budget {
			manifest.Omitted = append(manifest.Omitted, Omitted{Name: fe.name, Size: fe.size, Reason: "超出压缩包体积预算"})
			continue
		}
		size, sum, err := addFile(zw, fe.path, fe.name, buf)
		if err != nil {
			zw.Close()
			return err
		}
		used += size
		manifest.Files = append(manifest.Files, Entry{Name: fe.name, Size: size, SHA256: sum})
	}
	// The manifest goes in last; it cannot contain its own hash.
	mb, err := json.MarshalIndent(manifest, "", " ")
	if err != nil {
		return err
	}
	if err := addBytes(zw, "manifest.json", mb); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return f.Sync()
}

func addFile(zw *zip.Writer, path, name string, buf []byte) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	w, err := newEntry(zw, name)
	if err != nil {
		return 0, "", err
	}
	h := sha256.New()
	n, err := io.CopyBuffer(io.MultiWriter(w, h), f, buf)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func addBytes(zw *zip.Writer, name string, b []byte) error {
	w, err := newEntry(zw, name)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func newEntry(zw *zip.Writer, name string) (io.Writer, error) {
	hdr := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Now().Truncate(time.Second)}
	return zw.CreateHeader(hdr)
}

// Verify re-reads the archive so CRC errors surface before it leaves the host.
func Verify(zipPath string) (int, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return 0, err
	}
	defer zr.Close()
	buf := make([]byte, 256<<10)
	n := 0
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			return n, err
		}
		if _, err := io.CopyBuffer(io.Discard, rc, buf); err != nil {
			rc.Close()
			return n, errors.New("校验失败: " + zf.Name + ": " + err.Error())
		}
		rc.Close()
		n++
	}
	return n, nil
}

// Limits for unpacking a package on the analyst's side.
const (
	extractMaxFiles = 20000
	extractMaxTotal = int64(8) << 30
)

// Extract unpacks a package into dest and returns the number of files
// written. The package is treated as untrusted input: entry names are
// confined to dest, links are skipped, and file count and total size are
// bounded. CRC mismatches from a damaged package surface here as errors.
func Extract(zipPath, dest string) (int, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return 0, err
	}
	defer zr.Close()
	if len(zr.File) > extractMaxFiles {
		return 0, fmt.Errorf("压缩包内文件过多: %d", len(zr.File))
	}
	root, err := filepath.Abs(dest)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return 0, err
	}
	buf := make([]byte, 256<<10)
	n := 0
	var total int64
	for _, zf := range zr.File {
		if !safeEntryName(zf.Name) {
			continue
		}
		target := filepath.Join(root, filepath.FromSlash(zf.Name))
		if !strings.HasPrefix(target, root+string(filepath.Separator)) {
			continue // an entry trying to write outside dest
		}
		if zf.FileInfo().IsDir() {
			os.MkdirAll(target, 0o755)
			continue
		}
		if !zf.Mode().IsRegular() {
			continue
		}
		if declared := int64(zf.UncompressedSize64); declared >= 0 {
			total += declared
		}
		if total > extractMaxTotal {
			return n, errors.New("解压总量超过上限")
		}
		rc, err := zf.Open()
		if err != nil {
			return n, err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			rc.Close()
			return n, err
		}
		f, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			rc.Close()
			return n, err
		}
		// A lying header cannot stream forever: stop just past the declared size.
		limit := int64(1) << 40
		if declared := int64(zf.UncompressedSize64); declared >= 0 {
			limit = declared + 1
		}
		_, cerr := io.CopyBuffer(f, io.LimitReader(rc, limit), buf)
		f.Close()
		rc.Close()
		if cerr != nil {
			return n, fmt.Errorf("解压 %s 失败: %w", zf.Name, cerr)
		}
		n++
	}
	return n, nil
}

// VerifyManifest re-hashes an unpacked package against the manifest written
// on the host. A package that travelled by USB or chat should not be trusted
// just because it opens.
func VerifyManifest(dir string) (checked int, problems []string, err error) {
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return 0, nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return 0, nil, err
	}
	buf := make([]byte, 256<<10)
	for _, fe := range m.Files {
		if !safeEntryName(fe.Name) {
			problems = append(problems, fe.Name+": 清单中的路径不合法")
			continue
		}
		f, err := os.Open(filepath.Join(dir, filepath.FromSlash(fe.Name)))
		if err != nil {
			problems = append(problems, fe.Name+": 缺失")
			continue
		}
		h := sha256.New()
		n, cerr := io.CopyBuffer(h, f, buf)
		f.Close()
		switch {
		case cerr != nil:
			problems = append(problems, fe.Name+": 读取失败 "+cerr.Error())
		case n != fe.Size || hex.EncodeToString(h.Sum(nil)) != fe.SHA256:
			problems = append(problems, fe.Name+": 与采集清单中的哈希不一致(内容被改动或传输损坏)")
		}
		checked++
	}
	return checked, problems, nil
}

// safeEntryName rejects names that could not have come from ertrace: absolute
// paths, parent references, and characters Windows reads as streams or
// wildcards.
func safeEntryName(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.HasPrefix(name, `\`) {
		return false
	}
	cleaned := filepath.Clean(filepath.FromSlash(name))
	if filepath.IsAbs(cleaned) || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return false
	}
	return !strings.ContainsAny(name, ":*?|\"<>\x00")
}

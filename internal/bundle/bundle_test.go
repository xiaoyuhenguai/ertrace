package bundle

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBuildVerifyExtractRoundTrip(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "summary.json"), `{"host":"web01"}`)
	write(t, filepath.Join(src, "findings", "账号.json"), "用户")
	write(t, filepath.Join(src, "logs", "events.jsonl"), strings.Repeat("行\n", 5000))
	zipPath := filepath.Join(t.TempDir(), "pkg.zip")
	m := &Manifest{Tool: "ertrace", Version: "test", Host: "web01"}
	if err := Build(context.Background(), src, zipPath, 0, m); err != nil {
		t.Fatal(err)
	}
	if n, err := Verify(zipPath); err != nil || n != 4 {
		t.Fatalf("Verify = %d, %v", n, err)
	}
	if len(m.Files) != 3 || len(m.Omitted) != 0 {
		t.Fatalf("manifest lists %d files, %d omitted", len(m.Files), len(m.Omitted))
	}
	for _, fe := range m.Files {
		if fe.SHA256 == "" || fe.Size == 0 {
			t.Errorf("entry %s has no hash or size", fe.Name)
		}
	}

	dest := filepath.Join(t.TempDir(), "unpacked")
	n, err := Extract(zipPath, dest)
	if err != nil || n != 4 {
		t.Fatalf("Extract = %d, %v", n, err)
	}
	if got := read(t, filepath.Join(dest, "findings", "账号.json")); got != "用户" {
		t.Errorf("non-ASCII name was not preserved: %q", got)
	}
	if got := read(t, filepath.Join(dest, "summary.json")); got != `{"host":"web01"}` {
		t.Errorf("content changed: %q", got)
	}
	if _, err := os.Stat(filepath.Join(dest, "manifest.json")); err != nil {
		t.Error("manifest.json missing from the package")
	}

	checked, problems, err := VerifyManifest(dest)
	if err != nil || checked != 3 || len(problems) != 0 {
		t.Fatalf("VerifyManifest = %d, %v, %v", checked, problems, err)
	}
}

func TestVerifyManifestDetectsTampering(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "summary.json"), "original")
	zipPath := filepath.Join(t.TempDir(), "pkg.zip")
	if err := Build(context.Background(), src, zipPath, 0, &Manifest{}); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	if _, err := Extract(zipPath, dest); err != nil {
		t.Fatal(err)
	}
	if _, problems, _ := VerifyManifest(dest); len(problems) != 0 {
		t.Fatalf("an intact package reported %v", problems)
	}
	write(t, filepath.Join(dest, "summary.json"), "tampered")
	checked, problems, err := VerifyManifest(dest)
	if err != nil || checked != 1 || len(problems) != 1 || !strings.Contains(problems[0], "summary.json") {
		t.Fatalf("VerifyManifest = %d, %v, %v", checked, problems, err)
	}
	os.Remove(filepath.Join(dest, "summary.json"))
	if _, problems, _ := VerifyManifest(dest); len(problems) != 1 || !strings.Contains(problems[0], "缺失") {
		t.Errorf("a missing file was not reported: %v", problems)
	}
	if _, _, err := VerifyManifest(t.TempDir()); err == nil {
		t.Error("a directory without a manifest verified")
	}
}

func TestBuildBudgetOmitsHeavyFilesLast(t *testing.T) {
	src := t.TempDir()
	write(t, filepath.Join(src, "report.md"), "small")
	write(t, filepath.Join(src, "logs", "big.jsonl"), strings.Repeat("x", 64<<10))
	m := &Manifest{}
	zipPath := filepath.Join(t.TempDir(), "pkg.zip")
	if err := Build(context.Background(), src, zipPath, 8<<10, m); err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != 1 || m.Files[0].Name != "report.md" {
		t.Errorf("kept files = %+v", m.Files)
	}
	if len(m.Omitted) != 1 || m.Omitted[0].Name != "logs/big.jsonl" {
		t.Errorf("omitted = %+v", m.Omitted)
	}
	if n, err := Verify(zipPath); err != nil || n != 2 {
		t.Errorf("Verify = %d, %v", n, err)
	}
}

func TestExtractRefusesEscapingEntries(t *testing.T) {
	root := t.TempDir()
	zipPath := filepath.Join(root, "evil.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, name := range []string{"ok.txt", "../escape.txt", "../../outside.txt", "/abs.txt", `C:\drive.txt`, "a/../../up.txt", "stream.txt:hidden"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte("x"))
	}
	zw.Close()
	f.Close()

	dest := filepath.Join(root, "unpacked")
	n, err := Extract(zipPath, dest)
	if err != nil || n != 1 {
		t.Fatalf("Extract = %d, %v", n, err)
	}
	if read(t, filepath.Join(dest, "ok.txt")) != "x" {
		t.Error("the legitimate entry was not written")
	}
	var found []string
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && p != zipPath {
			found = append(found, p)
		}
		return nil
	})
	if len(found) != 1 {
		t.Errorf("entries escaped the destination: %v", found)
	}
}

func TestExtractReportsDamagedArchive(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "bad.zip")
	f, _ := os.Create(zipPath)
	zw := zip.NewWriter(f)
	w, _ := zw.CreateHeader(&zip.FileHeader{Name: "summary.json", Method: zip.Store})
	w.Write([]byte("hello world, this is the evidence"))
	zw.Close()
	f.Close()

	b, _ := os.ReadFile(zipPath)
	i := bytes.Index(b, []byte("evidence"))
	b[i] ^= 0xFF
	os.WriteFile(zipPath, b, 0o644)
	if _, err := Extract(zipPath, t.TempDir()); err == nil {
		t.Error("a checksum mismatch was not reported")
	}
}

func TestSafeEntryName(t *testing.T) {
	for _, bad := range []string{"", "/etc/passwd", `C:\x`, "../x", "a/../../x", "x:stream", "a*", ".."} {
		if safeEntryName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, ok := range []string{"summary.json", "findings/events.json", "logs/中文 名.txt"} {
		if !safeEntryName(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
}

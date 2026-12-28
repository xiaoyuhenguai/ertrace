package collect

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestTailLinesLargeFile points TailLines at a 1 GiB file whose tail holds two
// lines. The reader must seek to the tail instead of loading the file: the
// returned data is complete and the heap stays flat even though the file is
// three orders of magnitude larger than maxBytes.
func TestTailLinesLargeFile(t *testing.T) {
	if testing.Short() {
		t.Skip("1 GiB temporary file")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "big.log")

	const size = 1 << 30
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		f.Close()
		t.Fatal(err)
	}
	tail := "\ntail-a\n\ntail-b\n"
	if _, err := f.WriteAt([]byte(tail), size-int64(len(tail))); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	var got []string
	n, truncated, err := TailLines(context.Background(), p, 64<<10, func(line []byte) error {
		got = append(got, string(line))
		return nil
	})
	if err != nil {
		t.Fatalf("TailLines: %v", err)
	}
	if n != size {
		t.Errorf("size = %d, want %d", n, size)
	}
	if !truncated {
		t.Error("truncated = false, want true for a 1 GiB file read with a 64 KiB tail")
	}
	joined := strings.Join(got, "\n")
	for _, want := range []string{"tail-a", "tail-b"} {
		if !strings.Contains(joined, want) {
			t.Errorf("tail missing %q; got %q", want, joined)
		}
	}

	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); grew > 8<<20 {
		t.Errorf("heap grew by %d bytes; reading a 1 GiB file must not scale with file size", grew)
	}
}

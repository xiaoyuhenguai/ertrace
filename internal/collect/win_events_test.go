//go:build windows

package collect

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestNativeEventsFromSample(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "System32", "winevt", "Logs")
	if err := os.MkdirAll(logs, 0o755); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join("..", "evtx", "testdata", "sample.evtx"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logs, "Application.evtx"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SystemRoot", root)

	c := NewCtx(context.Background(), &Options{}, t.TempDir(), NewLogger(io.Discard))
	spec := ChanSpec{Name: "Application", IDs: []int{1013}, Cap: 5}
	var got []*rawEvent
	if err := nativeEvents(c, spec, func(r *rawEvent) { got = append(got, r) }); err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 || len(got) > 5 {
		t.Fatalf("records = %d, want 1..5", len(got))
	}
	for _, r := range got {
		if r.EventID != 1013 || r.Channel != "Application" {
			t.Errorf("unexpected event: id=%d channel=%q", r.EventID, r.Channel)
		}
		if ev := NormalizeWinEvent(r, SIDName); ev == nil || ev.Kind == "" {
			t.Errorf("normalisation failed for %+v", r)
		}
	}

	// A spec that asks for an event ID absent from the sample yields nothing.
	none := ChanSpec{Name: "Application", IDs: []int{4624}, Cap: 10}
	n := 0
	if err := nativeEvents(c, none, func(*rawEvent) { n++ }); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("got %d events for absent ID, want 0", n)
	}

	one := 0
	if err := nativeEvents(c, ChanSpec{Name: "Application", IDs: []int{1013}, Cap: 1}, func(*rawEvent) { one++ }); err != nil || one != 1 {
		t.Fatalf("cap=1 gave %d records, err=%v", one, err)
	}
}

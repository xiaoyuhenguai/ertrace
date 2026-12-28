package evtx

import (
	"bytes"
	"encoding/xml"
	"io"
	"os"
	"strings"
	"testing"
)

func TestParseSample(t *testing.T) {
	data, err := os.ReadFile("testdata/sample.evtx")
	if err != nil {
		t.Fatal(err)
	}
	var n int
	var first, last Event
	var firstXML string
	err = ParseBytes(data, func(ev *Event) error {
		if n == 0 {
			first = *ev
			firstXML = string(ev.XML)
		}
		last = *ev
		n++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != 74 {
		t.Fatalf("records = %d, want 74", n)
	}
	if first.Time.IsZero() || last.Time.Before(first.Time) {
		t.Errorf("bad timestamps: first=%s last=%s", first.Time, last.Time)
	}
	if first.RecordID == 0 || last.RecordID != 74 {
		t.Errorf("record ids: first=%d last=%d", first.RecordID, last.RecordID)
	}
	if !strings.HasPrefix(firstXML, "<Event xmlns=") {
		t.Errorf("not an Event element: %.80q", firstXML)
	}
	if !strings.Contains(firstXML, "<EventID Qualifiers=") {
		t.Errorf("missing EventID: %.200q", firstXML)
	}
}

func TestEveryRecordIsWellFormedXML(t *testing.T) {
	data, err := os.ReadFile("testdata/sample.evtx")
	if err != nil {
		t.Fatal(err)
	}
	n, withData, withUserData := 0, 0, 0
	err = ParseBytes(data, func(ev *Event) error {
		dec := xml.NewDecoder(bytes.NewReader(ev.XML))
		root := ""
		for {
			tok, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("record %d: %v (xml: %.160s)", ev.RecordID, err, ev.XML)
			}
			if se, ok := tok.(xml.StartElement); ok && root == "" {
				root = se.Name.Local
			}
		}
		if root != "Event" {
			t.Fatalf("record %d: root = %q", ev.RecordID, root)
		}
		if !bytes.Contains(ev.XML, []byte("<EventRecordID>")) {
			t.Fatalf("record %d: missing EventRecordID", ev.RecordID)
		}
		if bytes.Contains(ev.XML, []byte("<EventData>")) {
			withData++
		}
		if bytes.Contains(ev.XML, []byte("<UserData>")) {
			withUserData++
		}
		n++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("records=%d with EventData=%d with UserData=%d", n, withData, withUserData)
	if withData == 0 {
		t.Error("no record rendered an EventData block")
	}
}

func TestParseStopsOnErrStop(t *testing.T) {
	data, err := os.ReadFile("testdata/sample.evtx")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	err = ParseBytes(data, func(ev *Event) error {
		n++
		if n == 3 {
			return ErrStop
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ErrStop should end cleanly, got %v", err)
	}
	if n != 3 {
		t.Fatalf("records = %d, want 3", n)
	}
}

func TestParseBadSignature(t *testing.T) {
	if err := ParseBytes(make([]byte, 8192), func(*Event) error { return nil }); err == nil {
		t.Fatal("expected error for zero-filled image")
	}
}

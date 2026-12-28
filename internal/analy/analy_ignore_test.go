package analy

import (
	"strings"
	"testing"

	"ertrace/internal/collect"
)

func procOutput(ignore []string, p collect.Process) *collect.Output {
	return &collect.Output{
		Ignore: ignore,
		Results: []*collect.Result{
			{Module: "processes", Data: &collect.Processes{Items: []collect.Process{p}}},
		},
	}
}

func TestIgnoreListSuppressesAndIsRecorded(t *testing.T) {
	p := collect.Process{PID: 42, Name: "bad.exe", Exe: `C:\Tools\bad.exe`, Flags: []string{"temp_dir"}}
	kept := Run(procOutput(nil, p))
	if len(kept.Entities) != 1 {
		t.Fatalf("without ignore list: entities = %+v", kept.Entities)
	}
	an := Run(procOutput([]string{`c:\tools\*`}, p))
	if len(an.Entities) != 0 {
		t.Fatalf("ignored process still listed: %+v", an.Entities)
	}
	if len(an.Ignored) != 1 || !strings.Contains(an.Ignored[0], "忽略规则") {
		t.Fatalf("ignored hits = %v", an.Ignored)
	}
}

func TestTrustedSignatureDiscountsWeakFlags(t *testing.T) {
	weak := collect.Process{PID: 43, Name: "tool.exe", Exe: `C:\Users\u\AppData\Local\Temp\tool.exe`, Flags: []string{"temp_dir"}}
	if an := Run(procOutput(nil, weak)); len(an.Entities) != 1 || an.Entities[0].Score != 35 {
		t.Fatalf("unsigned weak process: %+v", an.Entities)
	}
	signed := weak
	signed.Signed = collect.SigOK
	an := Run(procOutput(nil, signed))
	if len(an.Entities) != 0 {
		t.Fatalf("signed weak process should drop below the reporting line: %+v", an.Entities)
	}
}

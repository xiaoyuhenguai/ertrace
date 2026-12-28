package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"ertrace/internal/bundle"
)

// mockAPI stands in for the model endpoint and records what it was asked.
type mockAPI struct {
	srv  *httptest.Server
	mu   sync.Mutex
	seen []map[string]any
	auth []string
}

func newMockAPI(t *testing.T, status int) *mockAPI {
	t.Helper()
	m := &mockAPI{}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		m.mu.Lock()
		m.seen = append(m.seen, body)
		m.auth = append(m.auth, r.Header.Get("Authorization"))
		m.mu.Unlock()
		if status != http.StatusOK {
			w.WriteHeader(status)
			io.WriteString(w, `{"error":{"message":"Invalid API key","type":"authentication_error"}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for _, payload := range []string{
			`{"model":"deepseek-v4-pro","choices":[{"index":0,"delta":{"content":"# 应急响应研判报告"},"finish_reason":null}]}`,
			`{"model":"deepseek-v4-pro","choices":[{"index":0,"delta":{"content":"\n\n## 1. 结论\n已被入侵"},"finish_reason":"stop"}]}`,
			`{"model":"deepseek-v4-pro","choices":[],"usage":{"prompt_tokens":900,"completion_tokens":20,"total_tokens":920}}`,
		} {
			fmt.Fprintf(w, "data: %s\n\n", payload)
		}
		io.WriteString(w, "data: [DONE]\n\n")
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockAPI) calls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.seen)
}

func (m *mockAPI) body(t *testing.T, i int) map[string]any {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if i >= len(m.seen) {
		t.Fatalf("request %d was never sent (%d calls)", i, len(m.seen))
	}
	return m.seen[i]
}

// silence captures stdout and stderr for the duration of a test.
func silence(t *testing.T) func() string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "console")
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = f, f
	return func() string {
		os.Stdout, os.Stderr = oldOut, oldErr
		f.Close()
		b, _ := os.ReadFile(f.Name())
		return string(b)
	}
}

const sampleSummary = `{"meta":{"host":"web01","os":"linux","privileged":false},"risk":{"level":"high","score":80,` +
	`"confidence":"medium","summary":"发现 1 个可疑对象"},"attacker_ips":[{"ip":"203.0.113.9","score":85,"roles":["brute_force"]}]}`

// package builds an evidence package the way a collection on the host would.
func makePackage(t *testing.T) (work, zipPath string) {
	t.Helper()
	work = t.TempDir()
	os.MkdirAll(filepath.Join(work, "findings"), 0o755)
	os.WriteFile(filepath.Join(work, "summary.json"), []byte(sampleSummary), 0o644)
	os.WriteFile(filepath.Join(work, "findings", "events.json"), []byte(`{"kinds":{}}`), 0o644)
	os.WriteFile(filepath.Join(work, "report.md"), []byte("# 应急响应研判报告\n"), 0o644)
	zipPath = filepath.Join(t.TempDir(), "ertrace_web01_20261226_010203.zip")
	if err := bundle.Build(context.Background(), work, zipPath, 0, &bundle.Manifest{Tool: "ertrace", Version: "test", Host: "web01"}); err != nil {
		t.Fatal(err)
	}
	return work, zipPath
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestReportFromPackage(t *testing.T) {
	api := newMockAPI(t, http.StatusOK)
	_, zipPath := makePackage(t)
	t.Setenv("DEEPSEEK_API_KEY", "sk-test")
	out := t.TempDir()
	done := silence(t)
	code := cmdReport([]string{zipPath, "-base-url", api.srv.URL, "-o", out})
	console := done()

	if code != ExitOK {
		t.Fatalf("exit code = %d\n%s", code, console)
	}
	report := read(t, filepath.Join(out, "report_ai.md"))
	if !strings.Contains(report, "## 1. 结论") || !strings.Contains(report, "已被入侵") {
		t.Errorf("report = %q", report)
	}
	if !strings.Contains(report, "tokens") {
		t.Errorf("report lacks the usage note: %q", report)
	}
	for _, name := range []string{"ai/response.md", "ai/meta.json", "ai/system_prompt.md", "findings/events.json", "manifest.json"} {
		if _, err := os.Stat(filepath.Join(out, name)); err != nil {
			t.Errorf("%s missing: %v", name, err)
		}
	}
	var meta struct {
		Model        string `json:"model"`
		FinishReason string `json:"finish_reason"`
		Usage        struct {
			PromptTokens int `json:"prompt_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal([]byte(read(t, filepath.Join(out, "ai", "meta.json"))), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Model != "deepseek-v4-pro" || meta.FinishReason != "stop" || meta.Usage.PromptTokens != 900 {
		t.Errorf("meta = %+v", meta)
	}
	if !strings.Contains(console, "完整性校验通过") {
		t.Errorf("the integrity check was not reported:\n%s", console)
	}

	body := api.body(t, 0)
	if body["model"] != "deepseek-v4-pro" || body["stream"] != true {
		t.Errorf("request = %v", body)
	}
	if th, _ := body["thinking"].(map[string]any); th["type"] != "enabled" {
		t.Errorf("thinking = %v", body["thinking"])
	}
	if api.auth[0] != "Bearer sk-test" {
		t.Errorf("authorization = %q", api.auth[0])
	}
	msgs, _ := body["messages"].([]any)
	user, _ := msgs[len(msgs)-1].(map[string]any)
	if !strings.Contains(user["content"].(string), `"host":"web01"`) || !strings.Contains(user["content"].(string), "203.0.113.9") {
		t.Errorf("the evidence summary was not sent: %v", user["content"])
	}
}

func TestReportFlagsAndInputs(t *testing.T) {
	api := newMockAPI(t, http.StatusOK)
	t.Setenv("DEEPSEEK_API_KEY", "sk-test")

	// A result directory is used as it is.
	work, zipPath := makePackage(t)
	done := silence(t)
	if code := cmdReport([]string{work, "-base-url", api.srv.URL, "-model", "deepseek-flash", "-no-thinking"}); code != ExitOK {
		t.Fatalf("directory input: exit code = %d\n%s", code, done())
	}
	done()
	if _, err := os.Stat(filepath.Join(work, "report_ai.md")); err != nil {
		t.Errorf("no report beside the summary: %v", err)
	}
	body := api.body(t, 0)
	if body["model"] != "deepseek-flash" {
		t.Errorf("model = %v", body["model"])
	}
	if th, _ := body["thinking"].(map[string]any); th["type"] != "disabled" {
		t.Errorf("-no-thinking had no effect: %v", body["thinking"])
	}

	// A bare summary.json works too.
	sum := filepath.Join(t.TempDir(), "summary.json")
	os.WriteFile(sum, []byte(sampleSummary), 0o644)
	done = silence(t)
	if code := cmdReport([]string{sum, "-api-key", "sk-flag", "-base-url", api.srv.URL}); code != ExitOK {
		t.Fatalf("summary input: exit code = %d\n%s", code, done())
	}
	done()
	if _, err := os.Stat(filepath.Join(filepath.Dir(sum), "report_ai.md")); err != nil {
		t.Errorf("no report beside the summary: %v", err)
	}
	if api.auth[1] != "Bearer sk-flag" {
		t.Errorf("-api-key lost: %q", api.auth[1])
	}

	// An unpacked package is never written over an occupied directory.
	occupied := strings.TrimSuffix(zipPath, filepath.Ext(zipPath))
	os.MkdirAll(occupied, 0o755)
	os.WriteFile(filepath.Join(occupied, "note.txt"), []byte("analyst notes"), 0o644)
	done = silence(t)
	if code := cmdReport([]string{zipPath, "-base-url", api.srv.URL}); code != ExitOK {
		t.Fatalf("occupied dir: exit code = %d\n%s", code, done())
	}
	console := done()
	if !strings.Contains(console, occupied+"_report") {
		t.Errorf("the occupied directory was not stepped around:\n%s", console)
	}
	if read(t, filepath.Join(occupied, "note.txt")) != "analyst notes" {
		t.Error("the analyst's directory was modified")
	}
}

func TestReportWithoutKey(t *testing.T) {
	newMockAPI(t, http.StatusOK)
	_, zipPath := makePackage(t)
	t.Setenv("DEEPSEEK_API_KEY", "")
	done := silence(t)
	code := cmdReport([]string{zipPath, "-base-url", "http://127.0.0.1:9"})
	console := done()
	if code != ExitError || !strings.Contains(console, "API Key") {
		t.Errorf("exit code = %d\n%s", code, console)
	}
}

func TestReportAPIFailure(t *testing.T) {
	newMockAPI(t, http.StatusUnauthorized)
	_, zipPath := makePackage(t)
	t.Setenv("DEEPSEEK_API_KEY", "sk-bad")
	done := silence(t)
	code := cmdReport([]string{zipPath, "-o", t.TempDir()})
	console := done()
	if code != ExitError || !strings.Contains(console, "API Key 无效") {
		t.Errorf("exit code = %d\n%s", code, console)
	}
}

func TestReportFlagsTamperedEvidence(t *testing.T) {
	api := newMockAPI(t, http.StatusOK)
	_, zipPath := makePackage(t)
	dir := t.TempDir()
	if _, err := bundle.Extract(zipPath, dir); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DEEPSEEK_API_KEY", "sk-test")
	os.WriteFile(filepath.Join(dir, "findings", "events.json"), []byte(`{"kinds":{"logon_ok":9999}}`), 0o644)
	done := silence(t)
	code := cmdReport([]string{dir, "-base-url", api.srv.URL})
	console := done()
	if code != ExitOK {
		t.Fatalf("exit code = %d\n%s", code, console)
	}
	if !strings.Contains(console, "完整性: findings/events.json") {
		t.Errorf("tampering was not reported:\n%s", console)
	}
	if r := read(t, filepath.Join(dir, "report_ai.md")); !strings.Contains(r, "与采集清单不一致") {
		t.Errorf("the report does not carry the integrity warning: %q", r)
	}
}

package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// endpoint is a stand-in for the chat completion API: it records every
// request and answers from a script.
type endpoint struct {
	srv   *httptest.Server
	mu    sync.Mutex
	seen  []request
	reply func(n int, w http.ResponseWriter, r *http.Request)
}

type request struct {
	Method, Path, Auth, Accept string
	Body                       map[string]any
}

func newEndpoint(t *testing.T, reply func(n int, w http.ResponseWriter, r *http.Request)) *endpoint {
	t.Helper()
	old := retryBackoff
	retryBackoff = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}
	t.Cleanup(func() { retryBackoff = old })
	e := &endpoint{reply: reply}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := request{Method: r.Method, Path: r.URL.Path, Auth: r.Header.Get("Authorization"), Accept: r.Header.Get("Accept")}
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &req.Body)
		e.mu.Lock()
		e.seen = append(e.seen, req)
		n := len(e.seen)
		e.mu.Unlock()
		e.reply(n, w, r)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *endpoint) hits() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.seen)
}

func (e *endpoint) at(i int) request {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.seen[i]
}

func (e *endpoint) client(thinking bool) *Client {
	return New(Config{BaseURL: e.srv.URL + "/", APIKey: "sk-test", Model: "deepseek-v4-pro",
		Thinking: thinking, MaxTokens: 4096, Timeout: 20 * time.Second})
}

func event(w io.Writer, payload string) {
	fmt.Fprintf(w, "data: %s\n\n", payload)
}

// answer is one complete streamed reply: reasoning, then text, then usage.
func answer(w io.Writer) {
	io.WriteString(w, ": keep-alive\n\n")
	event(w, `{"id":"c1","model":"deepseek-v4-pro","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"先看入口"},"finish_reason":null}]}`)
	event(w, `{"id":"c1","model":"deepseek-v4-pro","choices":[{"index":0,"delta":{"reasoning_content":"。"},"finish_reason":null}]}`)
	event(w, `{"id":"c1","model":"deepseek-v4-pro","choices":[{"index":0,"delta":{"content":"# 应急"},"finish_reason":null}]}`)
	event(w, `{"id":"c1","model":"deepseek-v4-pro","choices":[{"index":0,"delta":{"content":"响应研判报告"},"finish_reason":"stop"}],"usage":null}`)
	event(w, `{"id":"c1","model":"deepseek-v4-pro","choices":[],"usage":{"prompt_tokens":1200,"completion_tokens":34,"total_tokens":1234}}`)
	event(w, `[DONE]`)
}

func sse(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/event-stream")
}

func TestCompleteReadsStream(t *testing.T) {
	e := newEndpoint(t, func(n int, w http.ResponseWriter, r *http.Request) { sse(w); answer(w) })
	var deltas []string
	res, err := e.client(true).Complete(context.Background(), "系统提示", "证据", func(d string) { deltas = append(deltas, d) })
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if res.Content != "# 应急响应研判报告" {
		t.Errorf("content = %q", res.Content)
	}
	if strings.Join(deltas, "") != res.Content {
		t.Errorf("deltas %q do not add up to the content", deltas)
	}
	if res.ReasoningChars != 5 {
		t.Errorf("reasoning chars = %d, want 6", res.ReasoningChars)
	}
	if res.FinishReason != "stop" || res.Model != "deepseek-v4-pro" || res.Attempts != 1 {
		t.Errorf("finish=%q model=%q attempts=%d", res.FinishReason, res.Model, res.Attempts)
	}
	if res.Usage.PromptTokens != 1200 || res.Usage.CompletionTokens != 34 || res.Usage.TotalTokens != 1234 {
		t.Errorf("usage = %+v", res.Usage)
	}

	got := e.at(0)
	if got.Method != http.MethodPost || got.Path != "/chat/completions" {
		t.Errorf("request = %s %s", got.Method, got.Path)
	}
	if got.Auth != "Bearer sk-test" || !strings.HasPrefix(got.Accept, "text/event-stream") {
		t.Errorf("auth=%q accept=%q", got.Auth, got.Accept)
	}
	if got.Body["model"] != "deepseek-v4-pro" || got.Body["stream"] != true || got.Body["max_tokens"] != float64(4096) {
		t.Errorf("body = %v", got.Body)
	}
	if th, _ := got.Body["thinking"].(map[string]any); th["type"] != "enabled" {
		t.Errorf("thinking = %v", got.Body["thinking"])
	}
	if so, _ := got.Body["stream_options"].(map[string]any); so["include_usage"] != true {
		t.Errorf("stream_options = %v", got.Body["stream_options"])
	}
	msgs, _ := got.Body["messages"].([]any)
	if len(msgs) != 2 {
		t.Fatalf("messages = %v", got.Body["messages"])
	}
	for i, want := range []string{"system", "user"} {
		if m, _ := msgs[i].(map[string]any); m["role"] != want {
			t.Errorf("messages[%d] = %v", i, msgs[i])
		}
	}
}

func TestThinkingCanBeDisabled(t *testing.T) {
	e := newEndpoint(t, func(n int, w http.ResponseWriter, r *http.Request) { sse(w); answer(w) })
	if _, err := e.client(false).Complete(context.Background(), "s", "u", nil); err != nil {
		t.Fatal(err)
	}
	if th, _ := e.at(0).Body["thinking"].(map[string]any); th["type"] != "disabled" {
		t.Errorf("thinking = %v", e.at(0).Body["thinking"])
	}
}

func TestCompleteRetriesTransientFailure(t *testing.T) {
	e := newEndpoint(t, func(n int, w http.ResponseWriter, r *http.Request) {
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			io.WriteString(w, `{"error":{"message":"Server overloaded","type":"server_error"}}`)
			return
		}
		sse(w)
		answer(w)
	})
	var deltas []string
	res, err := e.client(true).Complete(context.Background(), "s", "u", func(d string) { deltas = append(deltas, d) })
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if res.Attempts != 2 || e.hits() != 2 {
		t.Errorf("attempts=%d hits=%d, want 2", res.Attempts, e.hits())
	}
	if strings.Join(deltas, "") != res.Content {
		t.Errorf("a retried attempt replayed deltas: %q", deltas)
	}
}

func TestCompleteDoesNotRetryClientErrors(t *testing.T) {
	e := newEndpoint(t, func(n int, w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":{"message":"Invalid API key","type":"authentication_error"}}`)
	})
	_, err := e.client(true).Complete(context.Background(), "s", "u", nil)
	var api *APIError
	if !errors.As(err, &api) || api.Status != 401 || api.Body != "Invalid API key" {
		t.Fatalf("err = %v", err)
	}
	if e.hits() != 1 {
		t.Errorf("hits = %d, a 401 must not be retried", e.hits())
	}
	if msg := FriendlyError(err); !strings.Contains(msg, "API Key") {
		t.Errorf("FriendlyError = %q", msg)
	}
}

func TestTruncatedStreamIsNotMistakenForSuccess(t *testing.T) {
	e := newEndpoint(t, func(n int, w http.ResponseWriter, r *http.Request) {
		sse(w)
		// Text arrives, then the connection drops before a finish reason.
		event(w, `{"model":"m","choices":[{"delta":{"content":"# 应急"},"finish_reason":null}]}`)
	})
	res, err := e.client(true).Complete(context.Background(), "s", "u", nil)
	if err == nil {
		t.Fatal("a stream without a finish reason was accepted as a complete answer")
	}
	if e.hits() != 3 {
		t.Errorf("hits = %d, want 3 attempts", e.hits())
	}
	if res == nil || res.Content != "# 应急" {
		t.Errorf("partial text was not kept: %+v", res)
	}
	if msg := FriendlyError(err); msg == "" {
		t.Error("FriendlyError is empty")
	}
}

func TestCompleteReportsEmptyStream(t *testing.T) {
	e := newEndpoint(t, func(n int, w http.ResponseWriter, r *http.Request) { sse(w) })
	res, err := e.client(true).Complete(context.Background(), "s", "u", nil)
	if !errors.Is(err, io.ErrUnexpectedEOF) || (res != nil && res.Content != "") || e.hits() != 3 {
		t.Errorf("res=%+v err=%v hits=%d", res, err, e.hits())
	}
}

func TestCompleteErrorInsideStream(t *testing.T) {
	e := newEndpoint(t, func(n int, w http.ResponseWriter, r *http.Request) {
		sse(w)
		event(w, `{"error":{"message":"Model Not Exist","type":"invalid_request_error"}}`)
	})
	_, err := e.client(true).Complete(context.Background(), "s", "u", nil)
	if err == nil || !strings.Contains(err.Error(), "Model Not Exist") {
		t.Fatalf("err = %v", err)
	}
}

func TestCompleteCancelledKeepsPartialText(t *testing.T) {
	e := newEndpoint(t, func(n int, w http.ResponseWriter, r *http.Request) {
		sse(w)
		event(w, `{"model":"m","choices":[{"delta":{"content":"部分结论"},"finish_reason":null}]}`)
		w.(http.Flusher).Flush()
		<-r.Context().Done() // the model is still "thinking"
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(300*time.Millisecond, cancel) // the analyst gives up mid-answer
	var shown strings.Builder
	res, err := e.client(true).Complete(ctx, "s", "u", func(d string) { shown.WriteString(d) })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if res == nil || res.Content != "部分结论" || shown.String() != "部分结论" {
		t.Errorf("res=%+v shown=%q", res, shown.String())
	}
	if e.hits() != 1 {
		t.Errorf("hits = %d, a cancelled request must not be retried", e.hits())
	}
}

func TestCompleteNeedsKey(t *testing.T) {
	if _, err := New(Config{}).Complete(context.Background(), "s", "u", nil); !errors.Is(err, ErrNoKey) {
		t.Fatalf("err = %v, want ErrNoKey", err)
	}
}

func TestDefaults(t *testing.T) {
	c := New(Config{BaseURL: " https://example.invalid/v1/ "})
	if c.cfg.BaseURL != "https://example.invalid/v1" || c.Model() != DefaultModel {
		t.Errorf("base=%q model=%q", c.cfg.BaseURL, c.Model())
	}
}

func TestPromptWrapsSummary(t *testing.T) {
	p := UserPrompt([]byte(`{"meta":{"host":"web01"}}`))
	if !strings.Contains(p, "```json") || !strings.Contains(p, `"host":"web01"`) {
		t.Errorf("prompt = %q", p)
	}
	for _, want := range []string{"置信度", "待确认", "不得臆造", "入侵路径"} {
		if !strings.Contains(SystemPrompt, want) {
			t.Errorf("system prompt lacks %q", want)
		}
	}
}

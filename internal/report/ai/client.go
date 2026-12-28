// Package ai talks to the DeepSeek chat API (OpenAI-compatible wire format).
// It streams the answer so a long report does not idle out, retries transient
// failures, and reports token usage.
package ai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Config is the connection setup; zero values fall back to defaults.
type Config struct {
	BaseURL   string
	APIKey    string
	Model     string
	Thinking  bool
	MaxTokens int
	Timeout   time.Duration
}

// Defaults.
const (
	DefaultBaseURL   = "https://api.deepseek.com"
	DefaultModel     = "deepseek-v4-pro"
	DefaultMaxTokens = 8192
	DefaultTimeout   = 10 * time.Minute
)

// Usage is the token accounting returned with the answer.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

// Response is the final answer plus metadata worth keeping with the report.
type Response struct {
	Content        string        `json:"content"`
	ReasoningChars int           `json:"reasoning_chars"`
	FinishReason   string        `json:"finish_reason"`
	Model          string        `json:"model"`
	Usage          Usage         `json:"usage"`
	Elapsed        time.Duration `json:"-"`
	ElapsedMS      int64         `json:"elapsed_ms"`
	Attempts       int           `json:"attempts"`
}

// APIError is a non-retryable refusal from the service.
type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("DeepSeek API 返回 HTTP %d: %s", e.Status, e.Body)
}

// ErrNoKey is returned when no API key was configured.
var ErrNoKey = errors.New("未配置 DeepSeek API Key（用 -api-key、环境变量 DEEPSEEK_API_KEY 或 config.json 提供）")

// Client sends chat requests to one endpoint.
type Client struct {
	cfg  Config
	http *http.Client
}

// New builds a client, filling defaults.
func New(cfg Config) *Client {
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}
	if cfg.Model == "" {
		cfg.Model = DefaultModel
	}
	if cfg.MaxTokens <= 0 {
		cfg.MaxTokens = DefaultMaxTokens
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	return &Client{cfg: cfg, http: &http.Client{}}
}

// Model returns the configured model name.
func (c *Client) Model() string { return c.cfg.Model }

type chatRequest struct {
	Model         string        `json:"model"`
	Messages      []chatMessage `json:"messages"`
	Stream        bool          `json:"stream"`
	StreamOptions streamOptions `json:"stream_options"`
	MaxTokens     int           `json:"max_tokens"`
	Thinking      thinkingOpt   `json:"thinking"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type streamOptions struct {
	IncludeUsage bool `json:"include_usage"`
}

type thinkingOpt struct {
	Type string `json:"type"`
}

type chatChunk struct {
	Model   string `json:"model"`
	Choices []struct {
		Delta struct {
			Content          string `json:"content"`
			ReasoningContent string `json:"reasoning_content"`
		} `json:"delta"`
		FinishReason *string `json:"finish_reason"`
	} `json:"choices"`
	Usage *Usage `json:"usage"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error"`
}

// Complete sends one request and returns the final answer. onDelta (optional)
// receives answer text as it arrives. A response cancelled by ctx is returned
// together with the error so partial output can still be saved.
func (c *Client) Complete(ctx context.Context, system, user string, onDelta func(string)) (*Response, error) {
	if c.cfg.APIKey == "" {
		return nil, ErrNoKey
	}
	thinking := "disabled"
	if c.cfg.Thinking {
		thinking = "enabled"
	}
	body, err := json.Marshal(chatRequest{
		Model: c.cfg.Model,
		Messages: []chatMessage{
			{Role: "system", Content: system},
			{Role: "user", Content: user},
		},
		Stream:        true,
		StreamOptions: streamOptions{IncludeUsage: true},
		MaxTokens:     c.cfg.MaxTokens,
		Thinking:      thinkingOpt{Type: thinking},
	})
	if err != nil {
		return nil, err
	}

	var last *Response
	for attempt := 1; attempt <= 3; attempt++ {
		// Deltas are held back until this attempt is known to be the last one,
		// so a retry does not replay text the caller has already shown.
		var pending []string
		res, err := c.once(ctx, body, func(d string) { pending = append(pending, d) })
		if res != nil {
			res.Attempts = attempt
		}
		final := err == nil || !retryable(err) || attempt == len(retryBackoff)+1 || ctx.Err() != nil
		if onDelta != nil && final {
			for _, d := range pending {
				onDelta(d)
			}
		}
		if err == nil || final {
			return res, err // an interrupted answer is returned together with its error
		}
		last = res
		select {
		case <-time.After(retryBackoff[attempt-1]):
		case <-ctx.Done():
			return last, ctx.Err()
		}
	}
	return last, errors.New("请求失败")
}

// retryBackoff is the pause before the second and the third attempt.
var retryBackoff = []time.Duration{2 * time.Second, 5 * time.Second}

// retryable says whether another attempt can plausibly succeed.
func retryable(err error) bool {
	var api *APIError
	if errors.As(err, &api) {
		switch api.Status {
		case 429, 500, 502, 503, 504, 529:
			return true
		}
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
}

func (c *Client) once(ctx context.Context, body []byte, onDelta func(string)) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.BaseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	started := time.Now()
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, &APIError{Status: resp.StatusCode, Body: extractError(b)}
	}
	out := &Response{}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	done := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "[DONE]" {
			done = true
			break
		}
		var chunk chatChunk
		if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
			continue // keep-alive or malformed line
		}
		if chunk.Error != nil {
			return stamp(out, started), fmt.Errorf("DeepSeek API 错误: %s", chunk.Error.Message)
		}
		if chunk.Model != "" {
			out.Model = chunk.Model
		}
		if chunk.Usage != nil {
			out.Usage = *chunk.Usage
		}
		for _, ch := range chunk.Choices {
			if ch.Delta.ReasoningContent != "" {
				out.ReasoningChars += len([]rune(ch.Delta.ReasoningContent))
			}
			if ch.Delta.Content != "" {
				out.Content += ch.Delta.Content
				if onDelta != nil {
					onDelta(ch.Delta.Content)
				}
			}
			if ch.FinishReason != nil {
				out.FinishReason = *ch.FinishReason
			}
		}
	}
	out = stamp(out, started)
	if err := sc.Err(); err != nil {
		return out, err
	}
	// Without a finish reason the answer was cut short, even if some text
	// arrived: a silently truncated report is worse than a flagged one.
	if !done && out.FinishReason == "" {
		return out, io.ErrUnexpectedEOF
	}
	return out, nil
}

// stamp records how long the attempt took, for code and for the archive.
func stamp(res *Response, started time.Time) *Response {
	res.Elapsed = time.Since(started)
	res.ElapsedMS = res.Elapsed.Milliseconds()
	return res
}

// extractError pulls the provider's message out of an error body.
func extractError(b []byte) string {
	var env struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(b, &env) == nil && env.Error.Message != "" {
		return env.Error.Message
	}
	return strings.TrimSpace(string(b))
}

// FriendlyError explains common failures in plain Chinese.
func FriendlyError(err error) string {
	var api *APIError
	if errors.As(err, &api) {
		switch api.Status {
		case 401:
			return "API Key 无效或已失效 (HTTP 401)"
		case 402:
			return "账户余额不足 (HTTP 402)"
		case 400:
			return "请求被拒绝 (HTTP 400)：" + api.Body + "（若提示模型不存在，请用 -model 指定可用模型）"
		case 429:
			return "请求过于频繁或并发超限 (HTTP 429)"
		case 503:
			return "服务繁忙 (HTTP 503)，可稍后重试"
		}
		return api.Error()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "AI 研判超时"
	}
	if errors.Is(err, context.Canceled) {
		return "AI 研判被中断"
	}
	return err.Error()
}

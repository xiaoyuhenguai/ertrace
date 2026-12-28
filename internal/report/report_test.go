package report

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"ertrace/internal/analy"
	"ertrace/internal/collect"
)

// roundTrip lets a test answer HTTP requests without a server.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestEnrichGeoSendsOnlyPublicCandidates(t *testing.T) {
	var sent string
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(r.Body)
		sent = string(body)
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(
			`[{"status":"success","country":"United States","countryCode":"US","regionName":"California","city":"Los Angeles",` +
				`"isp":"Example Hosting","as":"AS64500 Example LLC","hosting":true,"proxy":false,"query":"203.0.113.9"}]`))}, nil
	})}
	ips := []analy.IPProfile{{IP: "10.0.0.5"}, {IP: "203.0.113.9", Score: 85}}
	got, err := EnrichGeo(context.Background(), ips, client)
	if err != nil {
		t.Fatal(err)
	}
	if sent != `["203.0.113.9"]` {
		t.Errorf("sent %s: a private address leaked, or the candidate was missing", sent)
	}
	if got[0].Geo != nil {
		t.Errorf("the internal address was enriched: %v", got[0].Geo)
	}
	g := got[1].Geo
	if g["country"] != "United States" || g["city"] != "Los Angeles" || g["isp"] != "Example Hosting" || g["as"] != "64500 Example LLC" || g["hosting"] != "是" {
		t.Errorf("geo = %v", g)
	}
	if _, ok := g["proxy"]; ok {
		t.Errorf("proxy=false should be left out: %v", g)
	}
	if label := GeoLabel(g); !strings.Contains(label, "Los Angeles") || !strings.Contains(label, "机房") {
		t.Errorf("label = %q", label)
	}
	if ips[1].Geo != nil {
		t.Error("the caller's slice was modified")
	}
}

func TestEnrichGeoFailures(t *testing.T) {
	ips := []analy.IPProfile{{IP: "203.0.113.9"}}
	if _, err := EnrichGeo(context.Background(), []analy.IPProfile{{IP: "10.0.0.5"}}, nil); err != nil {
		t.Errorf("nothing to look up: %v", err)
	}
	down := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("connection refused")
	})}
	if _, err := EnrichGeo(context.Background(), ips, down); !errors.Is(err, ErrIPInfoUnavailable) {
		t.Errorf("unreachable: %v", err)
	}
	broken := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 502, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("bad gateway"))}, nil
	})}
	if _, err := EnrichGeo(context.Background(), ips, broken); !errors.Is(err, ErrIPInfoUnavailable) {
		t.Errorf("HTTP 502: %v", err)
	}
	garbage := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("<html>"))}, nil
	})}
	if _, err := EnrichGeo(context.Background(), ips, garbage); !errors.Is(err, ErrIPInfoUnavailable) {
		t.Errorf("non-JSON: %v", err)
	}
}

func TestFitKeepsSevereFindingsAtEveryTier(t *testing.T) {
	out := &collect.Output{Meta: &collect.Meta{Host: "h"}, Skipped: []collect.Skip{{Module: "events", Item: "Security", Reason: "拒绝访问"}}}
	an := &analy.Result{Risk: analy.Risk{Level: collect.SevHigh, Confidence: collect.ConfHigh, Summary: "s"}}
	for i := 0; i < 300; i++ {
		sev, score := collect.SevLow, 5
		switch {
		case i%25 == 0:
			sev, score = collect.SevCritical, 100
		case i%5 == 0:
			sev, score = collect.SevHigh, 60
		case i%2 == 0:
			sev = collect.SevMedium
		}
		an.Findings = append(an.Findings, collect.Finding{Module: "events", Title: fmt.Sprintf("finding %d", i), Severity: sev, Score: score, Detail: strings.Repeat("证据 ", 40)})
	}
	for i := 0; i < 2000; i++ {
		an.Timeline = append(an.Timeline, analy.Item{T: time.Unix(int64(i), 0), Kind: "logon_fail", Sev: collect.SevMedium, Msg: "登录失败"})
	}

	_, tier, tokens := Fit(out, an, 1<<30)
	if tier != 0 || tokens >= 1<<30 {
		t.Fatalf("tier = %d, tokens = %d", tier, tokens)
	}
	small, smallTier, smallTokens := Fit(out, an, 12000)
	if smallTier == 0 || smallTokens >= tokens {
		t.Fatalf("tier = %d, tokens = %d (full tier had %d)", smallTier, smallTokens, tokens)
	}
	var doc Summary
	if err := json.Unmarshal(small, &doc); err != nil {
		t.Fatal(err)
	}
	for _, sev := range []collect.Severity{collect.SevCritical, collect.SevHigh} {
		var total, kept int
		for _, f := range an.Findings {
			if f.Severity == sev {
				total++
			}
		}
		for _, f := range doc.Findings {
			if f.Severity == sev {
				kept++
			}
		}
		if kept != total {
			t.Errorf("%s findings: kept %d of %d", sev, kept, total)
		}
	}
	if len(doc.Findings) >= len(an.Findings) {
		t.Error("low findings were not trimmed")
	}
	if len(doc.Timeline) >= len(an.Timeline) {
		t.Error("timeline was not trimmed")
	}
	if len(doc.Skipped) != 1 {
		t.Errorf("the collection gap was dropped: %v", doc.Skipped)
	}
	if _, _, over := Fit(out, an, 1); over <= 1 {
		t.Error("an impossible budget was reported as met")
	}
}

func TestBuildListsOnlyNotableProcesses(t *testing.T) {
	now := time.Now()
	out := &collect.Output{Meta: &collect.Meta{Host: "h", WindowStart: collect.TimePtr(now.Add(-time.Hour))}}
	an := &analy.Result{}
	pr := &collect.Processes{Count: 400}
	for i := 0; i < 300; i++ {
		pr.Items = append(pr.Items, collect.Process{PID: i + 1, Name: "chrome.exe"})
	}
	pr.Items = append(pr.Items,
		collect.Process{PID: 900, Name: "svc.exe", Exe: `/tmp/svc.exe`, Flags: []string{"temp_dir"}},
		collect.Process{PID: 901, Name: "tool.exe", Exe: `C:\Users\a\tool.exe`, Flags: []string{"user_dir"}}) // below the listing threshold
	out.Results = append(out.Results, &collect.Result{Module: "processes", Data: pr})
	s := Build(out, an, tiers[0])
	if len(s.Processes.Flagged) != 1 || s.Processes.Flagged[0].PID != 900 {
		t.Errorf("flagged = %+v", s.Processes.Flagged)
	}
	if s.Processes.Count != 400 || len(s.Processes.Others) != 2 {
		t.Errorf("count=%d others=%v", s.Processes.Count, s.Processes.Others)
	}
}

func TestMarkdownRendersBothHalves(t *testing.T) {
	start := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	meta := &collect.Meta{Host: "web01", OS: "linux", Arch: "linux/amd64", User: "root", Privileged: true, Start: start, WindowStart: &start, WindowDays: 7}
	an := &analy.Result{Risk: analy.Risk{Level: collect.SevHigh, Confidence: collect.ConfHigh, Score: 90, Summary: "发现 2 个可疑对象"},
		AttackerIPs: []analy.IPProfile{{IP: "203.0.113.9", Score: 85, Severity: collect.SevCritical, Roles: []string{"brute_force", "entry"}, Fail: 120, OK: 1, First: start, Last: start, Confidence: collect.ConfHigh, Evidence: []string{"登录失败 ×120"}}},
		Entities:    []analy.Entity{{Type: "process", Name: "a|b", Score: 90, Severity: collect.SevCritical, Confidence: collect.ConfHigh, Reasons: []string{"镜像文件已被删除"}}},
		Timeline:    []analy.Item{{T: start, Kind: "logon_ok", Sev: collect.SevHigh, Msg: "first"}, {T: start.Add(time.Minute), Kind: "logon_ok", Sev: collect.SevHigh, Msg: "second"}}}
	skipped := []collect.Skip{{Module: "events", Item: "Security", Reason: "拒绝访问"}}

	offline := Markdown(meta, an, skipped, "", "")
	for _, want := range []string{"web01", "root", "管理员/root", "203.0.113.9", "brute_force,entry", "登录失败 ×120", `a\|b`, "采集范围与缺口", "Security", "ertrace report", "| first |", "| second |"} {
		if !strings.Contains(offline, want) {
			t.Errorf("offline report lacks %q", want)
		}
	}
	if i, j := strings.Index(offline, "| first |"), strings.Index(offline, "| second |"); i > j {
		t.Error("the timeline is not in chronological order")
	}
	if strings.Contains(offline, "ertrace ai") {
		t.Error("the report still points to the removed ai command")
	}

	online := Markdown(meta, an, skipped, "# 应急响应研判报告\n\n正文", "模型 x")
	for _, want := range []string{"# 应急响应研判报告\n\n正文", "> 模型 x", "附录：规则引擎离线结果"} {
		if !strings.Contains(online, want) {
			t.Errorf("online report lacks %q", want)
		}
	}

	unpriv := Markdown(&collect.Meta{Host: "h"}, an, nil, "", "")
	if !strings.Contains(unpriv, "普通权限") {
		t.Error("an unprivileged run is not called out")
	}
}

func TestEstTokens(t *testing.T) {
	if n := EstTokens([]byte(strings.Repeat("a", 700))); n != 200 {
		t.Errorf("700 ASCII chars = %d tokens, want 200", n)
	}
	if n := EstTokens([]byte(strings.Repeat("中", 110))); n != 100 {
		t.Errorf("110 CJK chars = %d tokens, want 100", n)
	}
	if b, _ := Marshal(&struct {
		A string `json:"a"`
	}{"<b>&"}); string(b) != `{"a":"<b>&"}` {
		t.Errorf("HTML characters were escaped: %s", b)
	}
}

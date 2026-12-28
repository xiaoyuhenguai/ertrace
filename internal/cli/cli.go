// Package cli wires collectors, rule engine, reporter and packager together
// behind a small command line. Collection (collect, the default) never touches
// the network: it runs on the host under investigation. The only online
// command is report, which an analyst runs elsewhere against the evidence
// package.
package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"ertrace/internal/analy"
	"ertrace/internal/bundle"
	"ertrace/internal/collect"
	"ertrace/internal/platform"
	"ertrace/internal/report"
	"ertrace/internal/report/ai"
	"ertrace/internal/sigma"
)

// Version is stamped into every artifact.
var Version = "0.2.1"

// Exit codes.
const (
	ExitOK       = 0
	ExitError    = 1
	ExitAIFailed = 2 // the AI call failed; the offline report is unaffected
)

// settings holds the flags of both commands. The AI and IP-geolocation
// settings are only read by report; collection is strictly offline.
type settings struct {
	OutDir        string
	Days          int
	LogMB         int
	BudgetMB      int
	RawEvtx       bool
	TimeoutSec    int
	ScanSeconds   int
	SummaryTokens int // budget for summary.json, in thousands of tokens
	Keep          bool
	Quiet         bool
	IOCFile       string
	IgnoreFile    string
	Profile       string
	Collectors    string
	SigmaDir      string
	NativeEvtx    bool
	IPInfo        bool
	ExtraLogs     multiFlag

	APIKey     string
	BaseURL    string
	Model      string
	Thinking   bool
	NoThinking bool
	MaxTokens  int
	AITimeout  time.Duration
}

// multiFlag collects repeated flag values.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func defaultSettings() settings {
	return settings{
		Days: 7, LogMB: 20, BudgetMB: 300, TimeoutSec: 600, ScanSeconds: 45, SummaryTokens: 48,
		BaseURL: ai.DefaultBaseURL, Model: ai.DefaultModel, Thinking: true,
		MaxTokens: ai.DefaultMaxTokens, AITimeout: ai.DefaultTimeout,
	}
}

// fileConfig mirrors config.json next to the executable. Pointers tell an
// absent key apart from an explicit zero.
type fileConfig struct {
	APIKey     string  `json:"api_key"`
	BaseURL    *string `json:"base_url"`
	Model      *string `json:"model"`
	Thinking   *bool   `json:"thinking"`
	MaxTokens  *int    `json:"max_tokens"`
	TimeoutSec *int    `json:"timeout_sec"`
	Days       *int    `json:"days"`
	LogMB      *int    `json:"log_mb"`
	BudgetMB   *int    `json:"budget_mb"`
}

func loadConfigFile(path string, s *settings) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var fc fileConfig
	if err := json.Unmarshal(b, &fc); err != nil {
		return fmt.Errorf("config.json 格式错误: %w", err)
	}
	if fc.APIKey != "" {
		s.APIKey = fc.APIKey
	}
	if fc.BaseURL != nil {
		s.BaseURL = *fc.BaseURL
	}
	if fc.Model != nil {
		s.Model = *fc.Model
	}
	if fc.Thinking != nil {
		s.Thinking = *fc.Thinking
	}
	if fc.MaxTokens != nil {
		s.MaxTokens = *fc.MaxTokens
	}
	if fc.TimeoutSec != nil {
		s.TimeoutSec = *fc.TimeoutSec
	}
	if fc.Days != nil {
		s.Days = *fc.Days
	}
	if fc.LogMB != nil {
		s.LogMB = *fc.LogMB
	}
	if fc.BudgetMB != nil {
		s.BudgetMB = *fc.BudgetMB
	}
	return nil
}

func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

// Main is the program entry; it returns the process exit code.
func Main(args []string) int {
	cmd := "collect"
	if len(args) > 0 {
		switch args[0] {
		case "collect", "report":
			cmd, args = args[0], args[1:]
		case "ai":
			fmt.Fprintln(os.Stderr, "ertrace 不再在被采集的主机上调用 AI：请先运行 ertrace 采集，再到能联网的机器上执行 ertrace report <包.zip>")
			return ExitError
		case "version":
			fmt.Printf("ertrace %s %s/%s\n", Version, runtime.GOOS, runtime.GOARCH)
			return ExitOK
		case "help", "-h", "--help":
			usage(os.Stdout)
			return ExitOK
		}
	}
	if cmd == "report" {
		return cmdReport(args)
	}
	// Double-click launch: no arguments and an interactive console.
	pause := len(args) == 0 && isTerminal(os.Stdin)
	return cmdCollect(args, pause)
}

func usage(w io.Writer) {
	fmt.Fprint(w, `ertrace `+Version+` — 主机应急响应取证与溯源工具

采集端（在被排查的主机上运行，全程离线、不联网）:
  ertrace                      一键采集：取证 → 规则分析 → 压缩包（可双击）
  ertrace collect [参数]       同上

分析端（在能联网的分析机上运行，处理拷回来的压缩包）:
  ertrace report <包.zip | 结果目录 | summary.json> [参数]
                               由 DeepSeek 生成溯源研判报告，写入 report_ai.md

  ertrace version | help

采集参数:
  -o dir            输出目录（默认当前目录）
  -days N           分析时间窗（天），0 = 不限          默认 7
  -log-mb N         单个文本日志只收尾部 N MB            默认 20
  -budget-mb N      压缩包体积上限                      默认 300
  -summary-tokens N summary.json 的 token 预算（千）    默认 48
  -raw-evtx         同时导出原始 Windows 事件日志(.evtx)
  -timeout N        总采集时间上限（秒）                 默认 600
  -ioc file         已知 IOC 文件（每行一个 IP / 域名 / 哈希）
  -ignore file      忽略名单（每行一个子串或通配符，命中的对象不计入结论）
  -collectors list  只采集指定模块，逗号分隔（如 processes,network,events）
  -profile name     采集档位: full(默认) | quick(不含文件扫描/历史记录)
  -sigma dir        Sigma 规则目录（.yml/.yaml），对采集到的事件做规则匹配
  -evtx-native      直接解析 .evtx 文件读取事件日志（默认用 wevtutil）
  -log-dir dir      额外的日志目录（可重复）
  -keep             保留未压缩的工作目录
  -quiet            不打印进度

分析参数（仅 report）:
  -api-key key      DeepSeek API Key（也可用环境变量 DEEPSEEK_API_KEY）
  -base-url url     接口地址                             默认 https://api.deepseek.com
  -model name       模型                                 默认 `+ai.DefaultModel+`
  -no-thinking      关闭深度思考（更快、更便宜）
  -max-tokens N     回答长度上限                          默认 8192
  -ai-timeout N     AI 请求总超时（如 10m）
  -ip-info          向 ip-api.com 查询可疑 IP 归属地（只发送候选 IP）
  -o dir            解压并输出报告的位置（默认压缩包所在目录）
  -quiet            不打印进度

API Key 优先级: -api-key > 环境变量 DEEPSEEK_API_KEY > 程序同目录 config.json
采集建议以管理员 / root 运行，以读取安全日志和其他用户的配置。
`)
}

func addCollectFlags(fs *flag.FlagSet, s *settings) {
	fs.StringVar(&s.OutDir, "o", s.OutDir, "输出目录")
	fs.IntVar(&s.Days, "days", s.Days, "分析时间窗（天），0 = 不限")
	fs.IntVar(&s.LogMB, "log-mb", s.LogMB, "单个日志收尾部 MB")
	fs.IntVar(&s.BudgetMB, "budget-mb", s.BudgetMB, "压缩包体积上限 MB")
	fs.IntVar(&s.SummaryTokens, "summary-tokens", s.SummaryTokens, "summary.json 的 token 预算（千）")
	fs.BoolVar(&s.RawEvtx, "raw-evtx", s.RawEvtx, "导出原始 evtx")
	fs.IntVar(&s.TimeoutSec, "timeout", s.TimeoutSec, "总采集时间上限（秒）")
	fs.IntVar(&s.ScanSeconds, "scan-seconds", s.ScanSeconds, "文件系统扫描时间上限（秒）")
	fs.BoolVar(&s.Keep, "keep", s.Keep, "保留工作目录")
	fs.BoolVar(&s.Quiet, "quiet", s.Quiet, "静默")
	fs.StringVar(&s.IOCFile, "ioc", s.IOCFile, "IOC 文件")
	fs.StringVar(&s.IgnoreFile, "ignore", s.IgnoreFile, "忽略名单")
	fs.StringVar(&s.Profile, "profile", s.Profile, "采集档位 full|quick")
	fs.StringVar(&s.Collectors, "collectors", s.Collectors, "只采集指定模块（逗号分隔）")
	fs.StringVar(&s.SigmaDir, "sigma", s.SigmaDir, "Sigma 规则目录")
	fs.BoolVar(&s.NativeEvtx, "evtx-native", s.NativeEvtx, "原生解析 evtx")
	fs.Var(&s.ExtraLogs, "log-dir", "额外的日志目录（可重复）")
}

func addAIFlags(fs *flag.FlagSet, s *settings) {
	fs.StringVar(&s.APIKey, "api-key", s.APIKey, "DeepSeek API Key")
	fs.StringVar(&s.BaseURL, "base-url", s.BaseURL, "API 地址")
	fs.StringVar(&s.Model, "model", s.Model, "模型")
	fs.BoolVar(&s.NoThinking, "no-thinking", false, "关闭深度思考")
	fs.IntVar(&s.MaxTokens, "max-tokens", s.MaxTokens, "回答长度上限")
	fs.DurationVar(&s.AITimeout, "ai-timeout", s.AITimeout, "AI 请求总超时")
}

func parse(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(flagsFirst(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(os.Stdout)
			return errHelp
		}
		return err
	}
	return nil
}

// flagsFirst moves every option ahead of the positional arguments. The flag
// package stops parsing at the first non-flag word, which alone would reject
// "ertrace report pkg.zip -quiet". An option that is not a boolean switch
// takes the word after it as its value.
func flagsFirst(fs *flag.FlagSet, args []string) []string {
	switches := map[string]bool{}
	fs.VisitAll(func(f *flag.Flag) {
		b, ok := f.Value.(interface{ IsBoolFlag() bool })
		switches[f.Name] = ok && b.IsBoolFlag()
	})
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			rest = append(rest, a)
			continue
		}
		flags = append(flags, a)
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") || switches[name] || i+1 >= len(args) {
			continue
		}
		i++
		flags = append(flags, args[i])
	}
	return append(flags, rest...)
}

var errHelp = errors.New("help")

func cmdCollect(args []string, pause bool) int {
	s := defaultSettings()
	cfgPath := filepath.Join(exeDir(), "config.json")
	if err := loadConfigFile(cfgPath, &s); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "警告: 读取 %s 失败: %v\n", cfgPath, err)
	}
	fs := flag.NewFlagSet("ertrace", flag.ContinueOnError)
	addCollectFlags(fs, &s)
	if err := parse(fs, args); err != nil {
		if errors.Is(err, errHelp) {
			return ExitOK
		}
		fmt.Fprintf(os.Stderr, "参数错误: %v（用 ertrace help 查看用法）\n", err)
		return ExitError
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "未知参数: %v\n", fs.Args())
		return ExitError
	}
	code := run(&s)
	if pause {
		fmt.Print("\n按回车键退出…")
		fmt.Scanln()
	}
	return code
}

// run performs one collection. Nothing here opens a network connection: the
// host under investigation may be compromised, isolated or watched.
func run(s *settings) int {
	log := collect.NewLogger(os.Stdout)
	log.Quiet = s.Quiet
	cols, err := selectCollectors(collect.Collectors(), s.Profile, s.Collectors)
	if err != nil {
		fmt.Fprintf(os.Stderr, "参数错误: %v\n", err)
		return ExitError
	}
	host, _ := os.Hostname()
	opts := &collect.Options{
		Days: s.Days, LogMB: s.LogMB, BudgetMB: s.BudgetMB, RawEvtx: s.RawEvtx, NativeEvtx: s.NativeEvtx,
		Timeout: time.Duration(s.TimeoutSec) * time.Second, ScanSeconds: s.ScanSeconds,
		IOCFile: s.IOCFile, IgnoreFile: s.IgnoreFile, ExtraLogDirs: s.ExtraLogs, Keep: s.Keep, Quiet: s.Quiet,
		Privileged: platform.IsAdmin(),
	}
	if s.IOCFile != "" {
		set, err := collect.LoadIOCs(s.IOCFile)
		if err != nil {
			log.Warn("IOC 文件读取失败: %v", err)
		} else {
			opts.IOCs = set
			log.Step("已加载 %d 条 IOC", set.Count)
		}
	}
	if s.IgnoreFile != "" {
		pats, err := collect.LoadIgnore(s.IgnoreFile)
		if err != nil {
			log.Warn("忽略名单读取失败: %v", err)
		} else {
			opts.Ignore = pats
			log.Step("已加载 %d 条忽略规则", len(pats))
		}
	}
	var sigmaRules *sigma.RuleSet
	if s.SigmaDir != "" {
		rs, err := sigma.LoadDir(s.SigmaDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Sigma 规则加载失败: %v\n", err)
			return ExitError
		}
		sigmaRules = rs
		log.Step("已加载 %d 条 Sigma 规则", rs.Len())
	}
	outBase := s.OutDir
	if outBase == "" {
		outBase, _ = os.Getwd()
		if !writable(outBase) {
			outBase = exeDir()
		}
	}
	work := filepath.Join(outBase, fmt.Sprintf("ertrace_%s_%s", safeName(host), time.Now().Format("20060102_150405")))
	if err := os.MkdirAll(filepath.Join(work, "findings"), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "无法创建输出目录: %v\n", err)
		return ExitError
	}
	meta := buildMeta(opts)
	log.Step("ertrace %s 开始采集  主机=%s  %s", Version, host, meta.OS)
	log.Step("权限=%s  时间窗=%s  输出=%s", privilegeLabel(opts.Privileged), windowLabel(opts), work)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	out := collectAll(ctx, opts, work, log, cols)
	applySystemFacts(out, meta)
	iocScan(out)
	if sigmaRules != nil {
		if n := applySigma(work, sigmaRules, out); n > 0 {
			log.Step("Sigma 规则命中 %d 次", n)
		}
	}
	an := analy.Run(out)
	meta.PeakMemMB = platform.PeakMemMB()

	if b, err := report.Marshal(an); err == nil {
		os.WriteFile(filepath.Join(work, "analysis.json"), b, 0o644)
	}
	if err := writeTimelineCSV(filepath.Join(work, "timeline.csv"), an); err != nil {
		log.Warn("写入 timeline.csv 失败: %v", err)
	}
	summary, tier, tokens := report.Fit(out, an, s.SummaryTokens*1000)
	os.WriteFile(filepath.Join(work, "summary.json"), summary, 0o644)
	log.Step("规则分析完成: 可疑对象 %d, 可疑来源地址 %d; 摘要约 %d token (裁剪层级 %d)", len(an.Entities), len(an.AttackerIPs)+len(an.InternalIPs), tokens, tier)

	md := report.Markdown(meta, an, out.Skipped, "", "")
	if err := os.WriteFile(filepath.Join(work, "report.md"), []byte(md), 0o644); err != nil {
		log.Warn("写入报告失败: %v", err)
	}

	manifest := &bundle.Manifest{
		Tool: "ertrace", Version: Version, Generated: time.Now(), Host: host, OS: meta.OS,
		Privileged: opts.Privileged, Params: params(s, opts, cols), PeakMemMB: meta.PeakMemMB, Skipped: out.Skipped,
	}
	manifest.Modules = collectorNames(cols)
	zipPath := work + ".zip"
	if _, err := os.Stat(zipPath); err == nil {
		zipPath += "." + time.Now().Format("150405.000")
	}
	if err := bundle.Build(ctx, work, zipPath, int64(s.BudgetMB)<<20, manifest); err != nil {
		fmt.Fprintf(os.Stderr, "打包失败: %v\n工作目录已保留: %s\n", err, work)
		return ExitError
	}
	if n, err := bundle.Verify(zipPath); err != nil {
		fmt.Fprintf(os.Stderr, "压缩包校验失败: %v\n工作目录已保留: %s\n", err, work)
		return ExitError
	} else if !s.Quiet {
		log.Step("压缩包已生成并校验: %d 个文件, %.1f MB", n, fileSize(zipPath)/(1<<20))
	}
	// A kept work directory gets the same manifest as the package, so it can
	// be checked by hand.
	if mb, err := json.MarshalIndent(manifest, "", " "); err == nil {
		os.WriteFile(filepath.Join(work, "manifest.json"), mb, 0o644)
	}
	if sum := fileHash(zipPath); sum != "" {
		os.WriteFile(zipPath+".sha256", []byte(sum+"  "+filepath.Base(zipPath)+"\n"), 0o644)
	}
	if !s.Keep {
		os.RemoveAll(work)
	}
	if len(manifest.Omitted) > 0 {
		log.Warn("%d 个文件因超出体积预算未入包（见 manifest.json），可调大 -budget-mb", len(manifest.Omitted))
	}
	printSummary(meta, an, out, zipPath, s.Quiet)
	return ExitOK
}

// collectAll runs the selected collectors serially under one overall deadline.
func collectAll(ctx context.Context, opts *collect.Options, work string, log *collect.Logger, cols []collect.Collector) *collect.Output {
	out := &collect.Output{Meta: buildMeta(opts), IOCs: opts.IOCs, Ignore: opts.Ignore}
	total, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	for _, col := range cols {
		if total.Err() != nil {
			out.Skipped = append(out.Skipped, collect.Skip{Module: col.Name, Item: "(未执行)", Reason: "总采集时间已用尽"})
			continue
		}
		runOne(total, opts, work, log, col, out)
	}
	return out
}

func runOne(total context.Context, opts *collect.Options, work string, log *collect.Logger, col collect.Collector, out *collect.Output) {
	ctx, cancel := context.WithTimeout(total, col.Timeout)
	defer cancel()
	c := collect.NewCtx(ctx, opts, work, log)
	c.Module = col.Name
	t0 := time.Now()
	res, err := col.Run(c)
	if res != nil && res.Data != nil {
		if werr := c.WriteJSON("findings/"+res.File, res.Data, true); werr != nil {
			c.Fail("findings/"+res.File, werr)
		}
	}
	c.Close()
	// One unreadable source can be tried several times (each Security query);
	// its gap needs one line, not one per attempt.
	for _, sk := range c.Skips() {
		if !hasSkip(out.Skipped, sk) {
			out.Skipped = append(out.Skipped, sk)
		}
	}
	if err != nil {
		out.Skipped = append(out.Skipped, collect.Skip{Module: col.Name, Item: "(整体)", Reason: collect.ErrText(err)})
	}
	if res != nil {
		out.Results = append(out.Results, res)
		out.Findings = append(out.Findings, res.Findings...)
	}
	note := ""
	if err != nil {
		note = " [部分失败: " + collect.ErrText(err) + "]"
	}
	log.Step("%-12s 完成 %5.1fs  发现 %d%s", col.Name, time.Since(t0).Seconds(), len(resFindings(res)), note)
}

func hasSkip(list []collect.Skip, sk collect.Skip) bool {
	for _, x := range list {
		if x == sk {
			return true
		}
	}
	return false
}

func resFindings(r *collect.Result) []collect.Finding {
	if r == nil {
		return nil
	}
	return r.Findings
}

func buildMeta(opts *collect.Options) *collect.Meta {
	host, _ := os.Hostname()
	username := ""
	if u, err := user.Current(); err == nil {
		username = u.Username
	}
	meta := &collect.Meta{
		Tool: "ertrace", Version: Version, Host: host, OS: platform.OSVersion(),
		Arch: runtime.GOOS + "/" + runtime.GOARCH, User: username, Privileged: opts.Privileged,
		Start: time.Now(), Timezone: time.Now().Format("-07:00"), WindowDays: opts.Days,
	}
	if w := opts.WindowStart(); !w.IsZero() {
		meta.WindowStart = &w
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			meta.IPs = append(meta.IPs, a.String())
		}
	}
	return meta
}

// applySystemFacts copies host facts out of the system collector into the meta block.
func applySystemFacts(out *collect.Output, meta *collect.Meta) {
	for _, r := range out.Results {
		m, ok := r.Data.(map[string]any)
		if !ok || r.Module != "system" {
			continue
		}
		if v, ok := m["boot_time"].(string); ok {
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				meta.BootTime = &t
			}
			delete(m, "boot_time")
		}
		if v, ok := m["domain"].(string); ok {
			meta.Domain = v
			delete(m, "domain")
		}
		meta.Extra = m
	}
}

func iocScan(out *collect.Output) {
	set := out.IOCs
	if set == nil || set.Count == 0 {
		return
	}
	m := &collect.IOCMatches{}
	idx := map[string]int{}
	add := func(kind, value, where string) {
		key := kind + "|" + value
		if i, ok := idx[key]; ok {
			m.Items[i].Where = collect.AppendBounded(m.Items[i].Where, collect.Clip(where, 160), 12)
			return
		}
		idx[key] = len(m.Items)
		m.Items = append(m.Items, collect.IOCMatch{Type: kind, Value: value, Where: []string{collect.Clip(where, 160)}})
	}
	text := func(s, where string) {
		if k, v := set.MatchText(s); k != "" {
			add(k, v, where)
		}
	}
	for _, r := range out.Results {
		switch d := r.Data.(type) {
		case *collect.EventSummary:
			for _, st := range d.IPs {
				if set.MatchIP(st.IP) {
					add("ip", st.IP, "日志来源: "+strings.Join(collect.Uniq(st.Sample, 3), "; "))
				}
			}
		case *collect.Network:
			for _, c := range d.Connections {
				if h := remoteHost(c.Remote); h != "" && set.MatchIP(h) {
					add("ip", h, fmt.Sprintf("实时连接 %s pid=%d %s", c.Remote, c.PID, c.Proc))
				}
			}
			for _, rec := range d.DNSCache {
				text(rec.Name, "DNS 缓存")
			}
			for _, h := range d.Hosts {
				text(h, "hosts 文件")
			}
		case *collect.Processes:
			for _, p := range d.Items {
				text(p.Cmdline, "进程命令行 pid="+itoa(p.PID))
				text(p.Exe, "进程路径 pid="+itoa(p.PID))
				if p.Hash != "" && set.MatchHash(p.Hash) {
					add("hash", strings.ToLower(p.Hash), "进程镜像 "+p.Exe)
				}
			}
		case *collect.Persistence:
			for _, it := range d.Items {
				text(it.Command, "自启动项 "+it.Kind+" "+it.Name)
				text(it.Target, "自启动项 "+it.Kind+" "+it.Name)
			}
		case *collect.Files:
			for _, f := range d.Items {
				if f.Hash != "" && set.MatchHash(f.Hash) {
					add("hash", strings.ToLower(f.Hash), "文件 "+f.Path)
				}
				text(f.Path, "文件")
			}
		case *collect.Histories:
			for _, h := range d.Items {
				for _, line := range h.Suspicious {
					text(line, "命令历史 "+h.Source)
				}
			}
		case *collect.WebResult:
			for _, st := range d.IPs {
				if set.MatchIP(st.IP) {
					add("ip", st.IP, "Web 访问日志")
				}
			}
			for _, q := range d.Requests {
				text(q.URI, "Web 请求 "+q.IP)
			}
		}
	}
	if len(m.Items) > 0 {
		out.Results = append(out.Results, &collect.Result{Module: "ioc", File: "ioc.json", Data: m})
		for i := range m.Items {
			out.Findings = append(out.Findings, collect.Finding{
				Module: "ioc", Category: collect.CatC2, Title: "命中已知 IOC: " + m.Items[i].Type,
				Detail: strings.Join(m.Items[i].Where, "; "), Severity: collect.SevHigh, Confidence: collect.ConfHigh, Score: 100,
				Subjects: []string{m.Items[i].Value}, IPs: ipc(m.Items[i]),
			})
		}
	}
}

func ipc(m collect.IOCMatch) []string {
	if m.Type == "ip" {
		return []string{m.Value}
	}
	return nil
}

func remoteHost(addr string) string {
	if i := strings.LastIndexByte(addr, ':'); i >= 0 {
		return strings.Trim(addr[:i], "[]")
	}
	return addr
}

func runAI(s *settings, summary []byte, work string, log *collect.Logger) (text, note string, err error) {
	if s.APIKey == "" {
		return "", "", ai.ErrNoKey
	}
	client := ai.New(ai.Config{BaseURL: s.BaseURL, APIKey: s.APIKey, Model: s.Model, Thinking: s.Thinking,
		MaxTokens: s.MaxTokens, Timeout: s.AITimeout})
	ctx, cancel := context.WithTimeout(context.Background(), s.AITimeout)
	defer cancel()
	started := time.Now()
	log.Step("AI 研判中: 模型 %s, 深度思考=%v, 摘要 %d KB", s.Model, s.Thinking, len(summary)/1024)
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if !s.Quiet {
					fmt.Fprintf(os.Stdout, "\r%-70s\r", "  …AI 仍在生成，已等待 "+time.Since(started).Round(time.Second).String())
				}
			}
		}
	}()
	res, err := client.Complete(ctx, ai.SystemPrompt, ai.UserPrompt(summary), nil)
	close(done)
	if !s.Quiet {
		fmt.Fprintf(os.Stdout, "\r%-70s\r", "")
	}
	dir := filepath.Join(work, "ai")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "system_prompt.md"), []byte(ai.SystemPrompt), 0o644)
	if res != nil {
		if b, jerr := report.Marshal(res); jerr == nil {
			os.WriteFile(filepath.Join(dir, "meta.json"), b, 0o644)
		}
		if res.Content != "" {
			os.WriteFile(filepath.Join(dir, "response.md"), []byte(res.Content), 0o644)
		}
	}
	if err != nil {
		if res != nil && res.Content != "" {
			return res.Content, "注意: AI 输出因错误而不完整: " + ai.FriendlyError(err), err
		}
		return "", "", err
	}
	note = fmt.Sprintf("模型 %s；输入 %d / 输出 %d tokens；耗时 %s", res.Model, res.Usage.PromptTokens, res.Usage.CompletionTokens, res.Elapsed.Round(time.Second))
	if res.FinishReason == "length" {
		note += "。注意: 输出因长度上限被截断，可用 -max-tokens 调大后重试"
	}
	return res.Content, note, nil
}

// cmdReport is the analyst half of the tool. It takes an evidence package
// gathered on the host, optionally looks up the candidate addresses, and has
// the model write a tracing report. It is the only command that talks to the
// network, and it belongs on the analyst's machine, not on the host.
func cmdReport(args []string) int {
	s := defaultSettings()
	if err := loadConfigFile(filepath.Join(exeDir(), "config.json"), &s); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "警告: 读取 config.json 失败: %v\n", err)
	}
	fs := flag.NewFlagSet("ertrace report", flag.ContinueOnError)
	addAIFlags(fs, &s)
	fs.BoolVar(&s.IPInfo, "ip-info", s.IPInfo, "查询可疑 IP 归属地")
	fs.StringVar(&s.OutDir, "o", s.OutDir, "解压与输出目录")
	fs.BoolVar(&s.Quiet, "quiet", s.Quiet, "静默")
	if err := parse(fs, args); err != nil {
		if errors.Is(err, errHelp) {
			return ExitOK
		}
		fmt.Fprintf(os.Stderr, "参数错误: %v\n", err)
		return ExitError
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "用法: ertrace report <包.zip | 结果目录 | summary.json>")
		return ExitError
	}
	s.Thinking = s.Thinking && !s.NoThinking
	if s.APIKey == "" {
		s.APIKey = os.Getenv("DEEPSEEK_API_KEY")
	}
	if s.APIKey == "" {
		fmt.Fprintln(os.Stderr, ai.FriendlyError(ai.ErrNoKey))
		return ExitError
	}
	log := collect.NewLogger(os.Stdout)
	log.Quiet = s.Quiet

	input := fs.Arg(0)
	dir, summaryPath := filepath.Dir(input), input
	var integrity string
	if !strings.HasSuffix(strings.ToLower(input), ".json") {
		var err error
		if dir, err = reportDir(input, s.OutDir); err != nil {
			fmt.Fprintf(os.Stderr, "准备分析目录失败: %v\n", err)
			return ExitError
		}
		summaryPath = filepath.Join(dir, "summary.json")
		log.Step("分析目录: %s", dir)
		switch checked, problems, verr := bundle.VerifyManifest(dir); {
		case verr != nil:
			fmt.Fprintf(os.Stderr, "警告: 未校验证据包完整性（%v）\n", verr)
		case len(problems) == 0:
			log.Step("包完整性校验通过: %d 个文件与采集清单一致", checked)
		default:
			for _, p := range problems {
				fmt.Fprintf(os.Stderr, "警告: 证据包完整性: %s\n", p)
			}
			integrity = fmt.Sprintf("注意: 证据包有 %d 个文件与采集清单不一致，引用其中内容前请先核实", len(problems))
		}
	}
	summary, err := os.ReadFile(summaryPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取摘要失败: %v\n", err)
		return ExitError
	}
	if s.IPInfo {
		if enriched, err := geoEnrich(summary); err != nil {
			log.Warn("IP 归属地查询失败: %v", err)
		} else {
			os.WriteFile(filepath.Join(dir, "summary_geo.json"), enriched, 0o644)
			summary = enriched
		}
	}
	text, note, err := runAI(&s, summary, dir, log)
	if text == "" {
		fmt.Fprintf(os.Stderr, "AI 研判失败: %s\n", ai.FriendlyError(err))
		return ExitError
	}
	outPath := filepath.Join(dir, "report_ai.md")
	body := text
	if integrity != "" {
		body += "\n\n---\n> " + integrity + "\n"
	}
	if note != "" {
		body += "\n\n---\n> " + note + "\n"
	}
	if err := os.WriteFile(outPath, []byte(body), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "写入报告失败: %v\n", err)
		return ExitError
	}
	fmt.Printf("AI 报告已写入 %s\n%s\n", outPath, note)
	if err != nil {
		fmt.Fprintf(os.Stderr, "警告: %s\n", ai.FriendlyError(err))
		return ExitAIFailed
	}
	return ExitOK
}

// reportDir resolves the directory the analysis works in: a package is
// unpacked beside itself (or into outDir), a result directory is used as is.
func reportDir(path, outDir string) (string, error) {
	if strings.HasSuffix(strings.ToLower(path), ".zip") {
		dest := outDir
		if dest == "" {
			dest = strings.TrimSuffix(path, filepath.Ext(path))
		}
		abs, err := filepath.Abs(dest)
		if err != nil {
			return "", err
		}
		// Never unpack over a directory that already holds something (the
		// host's own kept work directory, an earlier analysis): take a fresh name.
		base := abs
		for i := 0; ; i++ {
			candidate := base
			if i == 1 {
				candidate = base + "_report"
			} else if i > 1 {
				candidate = fmt.Sprintf("%s_report%d", base, i)
			}
			_, err := os.Stat(candidate)
			if os.IsNotExist(err) {
				abs = candidate
				break
			}
			if err != nil {
				return "", err
			}
			if entries, rerr := os.ReadDir(candidate); rerr == nil && len(entries) == 0 {
				abs = candidate // exists but empty: free to use
				break
			}
		}
		_, err = bundle.Extract(path, abs)
		return abs, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if st.IsDir() {
		return path, nil
	}
	return "", fmt.Errorf("不支持的输入 %s：需要 .zip 包、结果目录或 summary.json", path)
}

// geoEnrich fills in country and network of the candidate attacker addresses
// in a summary document. Only those addresses leave the machine.
func geoEnrich(summary []byte) ([]byte, error) {
	var s report.Summary
	if err := json.Unmarshal(summary, &s); err != nil {
		return nil, err
	}
	if len(s.AttackerIPs) == 0 {
		return summary, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	enriched, err := report.EnrichGeo(ctx, s.AttackerIPs, &http.Client{Timeout: 20 * time.Second})
	if err != nil {
		return nil, err
	}
	s.AttackerIPs = enriched
	return report.Marshal(&s)
}

func printSummary(meta *collect.Meta, an *analy.Result, out *collect.Output, zipPath string, quiet bool) {
	if quiet {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n━━━━━━━━━━ 研判摘要 ━━━━━━━━━━\n")
	fmt.Fprintf(&b, "风险等级: %s   置信度: %s   评分: %d\n", sevCN(an.Risk.Level), an.Risk.Confidence, an.Risk.Score)
	fmt.Fprintf(&b, "%s\n", an.Risk.Summary)
	critical, high, medium := 0, 0, 0
	for _, e := range an.Entities {
		switch e.Severity {
		case collect.SevCritical:
			critical++
		case collect.SevHigh:
			high++
		case collect.SevMedium:
			medium++
		}
	}
	fmt.Fprintf(&b, "可疑对象: %d (严重 %d / 高危 %d / 中危 %d)\n", len(an.Entities), critical, high, medium)
	for _, e := range first(an.Entities, 6) {
		fmt.Fprintf(&b, "  [%s] %s %s — %s\n", sevCN(e.Severity), entityTypeCN(e.Type), e.Name, firstReason(e.Reasons))
	}
	ips := append(append([]analy.IPProfile{}, an.AttackerIPs...), an.InternalIPs...)
	if len(ips) > 0 {
		fmt.Fprintf(&b, "可疑来源地址: %d\n", len(ips))
		for _, ip := range first(ips, 6) {
			tag := ""
			if ip.Private {
				tag = "(内网) "
			}
			fmt.Fprintf(&b, "  %s%s  评分 %d  角色 %s\n", tag, ip.IP, ip.Score, strings.Join(ip.Roles, ","))
		}
	}
	if len(out.Skipped) > 0 {
		fmt.Fprintf(&b, "采集缺口: %d 项（详见 report.md / manifest.json）\n", len(out.Skipped))
	}
	fmt.Fprintf(&b, "结果: %s (%.1f MB)   SHA256 %s\n", zipPath, fileSize(zipPath)/(1<<20), fileHash(zipPath))
	fmt.Fprintf(&b, "本工具峰值内存: %.1f MB\n", meta.PeakMemMB)
	os.Stdout.WriteString(b.String())
}

func entityTypeCN(t string) string {
	switch t {
	case "process":
		return "进程"
	case "file":
		return "文件"
	case "persistence":
		return "自启动"
	case "account":
		return "账号"
	case "webshell":
		return "Webshell"
	}
	return t
}

func sevCN(s collect.Severity) string {
	switch s {
	case collect.SevCritical:
		return "严重"
	case collect.SevHigh:
		return "高危"
	case collect.SevMedium:
		return "中危"
	case collect.SevLow:
		return "低危"
	}
	return "提示"
}

func first[T any](s []T, n int) []T {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func firstReason(reasons []string) string {
	if len(reasons) == 0 {
		return ""
	}
	return collect.Clip(strings.Join(reasons, "; "), 110)
}

func params(s *settings, opts *collect.Options, cols []collect.Collector) map[string]any {
	return map[string]any{
		"days": s.Days, "log_mb": s.LogMB, "budget_mb": s.BudgetMB, "raw_evtx": s.RawEvtx,
		"timeout_sec": s.TimeoutSec, "scan_seconds": s.ScanSeconds, "ioc_file": baseName(s.IOCFile),
		"ignore_file": baseName(s.IgnoreFile), "ignore_rules": len(opts.Ignore),
		"sigma_dir": baseName(s.SigmaDir), "evtx_native": s.NativeEvtx, "profile": s.Profile,
		"summary_tokens_k": s.SummaryTokens,
		"collectors":       collectorNames(cols), "window_start": metaTimeString(opts.WindowStart()),
	}
}

func baseName(path string) string {
	if path == "" {
		return ""
	}
	return filepath.Base(path)
}

func collectorNames(cols []collect.Collector) []string {
	var out []string
	for _, c := range cols {
		out = append(out, c.Name)
	}
	return out
}

func metaTimeString(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

func windowLabel(opts *collect.Options) string {
	if opts.Days <= 0 {
		return "不限"
	}
	return fmt.Sprintf("最近 %d 天", opts.Days)
}

func privilegeLabel(priv bool) string {
	if priv {
		return "管理员/root"
	}
	return "普通用户(建议提权运行)"
}

func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "host"
	}
	return b.String()
}

func writable(dir string) bool {
	f, err := os.CreateTemp(dir, ".ertrace-*")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return true
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

func fileSize(path string) float64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return float64(st.Size())
}

func fileHash(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil))
}

func itoa(n int) string { return fmt.Sprint(n) }

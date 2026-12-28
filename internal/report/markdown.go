package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"ertrace/internal/analy"
	"ertrace/internal/collect"
)

// Markdown renders the rule-engine part of the report. When an AI report
// exists it is placed first and this becomes the appendix it can be checked against.
func Markdown(meta *collect.Meta, an *analy.Result, skipped []collect.Skip, aiReport string, aiNote string) string {
	var b strings.Builder
	host, osName, user := "-", "-", "-"
	window := "不限"
	if meta != nil {
		host, osName, user = meta.Host, meta.OS+" "+meta.Arch, meta.User
		if meta.WindowStart != nil {
			window = meta.WindowStart.Local().Format("2006-01-02 15:04") + " 起（" + itoa(meta.WindowDays) + " 天）"
		}
	}
	b.WriteString("# 应急响应研判报告\n\n")
	b.WriteString("| 项目 | 值 |\n|---|---|\n")
	fmt.Fprintf(&b, "| 主机 | %s |\n", host)
	fmt.Fprintf(&b, "| 操作系统 | %s |\n", osName)
	fmt.Fprintf(&b, "| 采集身份 | %s", cell(user))
	if meta != nil && meta.Privileged {
		b.WriteString("（管理员/root）")
	} else {
		b.WriteString("（**普通权限**：部分日志与配置未读取，见采集缺口）")
	}
	b.WriteString(" |\n")
	if meta != nil {
		fmt.Fprintf(&b, "| 采集时间 | %s |\n", meta.Start.Local().Format("2006-01-02 15:04:05"))
	}
	fmt.Fprintf(&b, "| 分析时间窗 | %s |\n\n", window)

	if aiReport != "" {
		b.WriteString(aiReport)
		b.WriteString("\n\n")
		if aiNote != "" {
			b.WriteString("> " + aiNote + "\n\n")
		}
		b.WriteString("---\n\n# 附录：规则引擎离线结果\n\n")
	} else {
		b.WriteString("> 本报告由离线规则引擎在被采集主机上生成，未经过大模型研判。将压缩包拷回分析机后运行 `ertrace report <包.zip>` 可获得攻击路径还原。\n\n")
	}

	// Verdict
	risk := an.Risk
	fmt.Fprintf(&b, "## 结论\n\n**风险等级：%s**　置信度：%s　评分：%d\n\n%s\n\n",
		sevLabel(risk.Level), string(risk.Confidence), risk.Score, risk.Summary)

	// Attacker IPs
	b.WriteString("## 攻击来源地址\n\n")
	ips := append(append([]analy.IPProfile{}, an.AttackerIPs...), an.InternalIPs...)
	if len(ips) == 0 {
		b.WriteString("日志与实时连接中未发现达到阈值的可疑来源地址。\n\n")
	} else {
		b.WriteString("| IP | 评分 | 角色 | 失败/成功 | 首次 ~ 最后 | 置信度 | 依据 |\n|---|---|---|---|---|---|---|\n")
		for _, ip := range clip(ips, 40) {
			fmt.Fprintf(&b, "| %s%s | %d | %s | %d / %d | %s ~ %s | %s | %s |\n",
				ip.IP, internalTag(ip.Private), ip.Score, strings.Join(ip.Roles, ","),
				ip.Fail, ip.OK, shortTime(ip.First), shortTime(ip.Last), string(ip.Confidence),
				cell(strings.Join(clip(ip.Evidence, 4), "；")))
		}
		b.WriteString("\n")
	}

	// Entities
	b.WriteString("## 可疑对象（进程 / 文件 / 自启动 / 账号）\n\n")
	if len(an.Entities) == 0 {
		b.WriteString("没有对象达到告警阈值。\n\n")
	} else {
		b.WriteString("| 类型 | 对象 | 严重度 | 评分 | 置信度 | 判定依据 |\n|---|---|---|---|---|---|\n")
		for _, e := range clip(an.Entities, 60) {
			fmt.Fprintf(&b, "| %s | `%s` | %s | %d | %s | %s |\n", entityTypeName(e.Type), cell(e.Name),
				sevLabel(e.Severity), e.Score, string(e.Confidence), cell(strings.Join(e.Reasons, "；")))
		}
		b.WriteString("\n")
	}

	// Timeline
	b.WriteString("## 攻击时间线（规则引擎合并）\n\n")
	if len(an.Timeline) == 0 {
		b.WriteString("时间窗内没有可用于还原的事件记录。\n\n")
	} else {
		b.WriteString("| 时间 | 严重度 | 事件 | 来源 | IP / 账号 |\n|---|---|---|---|---|\n")
		items := an.Timeline
		if len(items) > 120 {
			items = items[len(items)-120:] // the most recent part of the story
		}
		// oldest first: an attack reads as a story, not a countdown
		for _, it := range items {
			who := it.IP
			if it.User != "" {
				who = strings.TrimSpace(who + " " + it.User)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", it.T.Local().Format("01-02 15:04:05"), sevLabel(it.Sev), cell(it.Msg), it.Src, cell(who))
		}
		b.WriteString("\n")
	}

	// Key findings
	b.WriteString("## 关键发现\n\n")
	if len(an.Findings) == 0 {
		b.WriteString("无。\n\n")
	} else {
		for _, f := range clip(an.Findings, 40) {
			when := ""
			if f.Time != nil {
				when = "（" + f.Time.Local().Format("01-02 15:04") + "）"
			}
			fmt.Fprintf(&b, "- **[%s] %s**%s：%s\n", sevLabel(f.Severity), f.Title, when, cell(f.Detail))
		}
		b.WriteString("\n")
	}

	// Objects suppressed by the user's ignore list stay visible here, so the
	// reader can tell "nothing found" from "found and filtered".
	if len(an.Ignored) > 0 {
		b.WriteString("## 已按忽略名单过滤\n\n")
		for _, line := range clip(an.Ignored, 40) {
			fmt.Fprintf(&b, "- %s\n", cell(line))
		}
		if len(an.Ignored) > 40 {
			fmt.Fprintf(&b, "- 另有 %d 条未列出（见 analysis.json）\n", len(an.Ignored)-40)
		}
		b.WriteString("\n")
	}

	// Collection gaps
	b.WriteString("## 采集范围与缺口\n\n")
	if len(skipped) == 0 {
		b.WriteString("所有采集项均成功读取。\n\n")
	} else {
		byMod := map[string][]collect.Skip{}
		for _, s := range skipped {
			byMod[s.Module] = append(byMod[s.Module], s)
		}
		modules := make([]string, 0, len(byMod))
		for m := range byMod {
			modules = append(modules, m)
		}
		sort.Strings(modules)
		b.WriteString("以下项目未能读取，对应结论可能不完整：\n\n")
		for _, m := range modules {
			for _, s := range clip(byMod[m], 8) {
				fmt.Fprintf(&b, "- `%s` %s：%s\n", m, cell(s.Item), cell(s.Reason))
			}
			if len(byMod[m]) > 8 {
				fmt.Fprintf(&b, "- `%s` 另有 %d 项未列出（见 manifest.json）\n", m, len(byMod[m])-8)
			}
		}
		b.WriteString("\n")
	}
	if meta != nil && !meta.Privileged {
		b.WriteString("> 提示：本次以普通权限运行。以管理员/root 重新运行可读取安全日志、计划任务、其他用户的配置等关键证据。\n\n")
	}
	b.WriteString("---\n\n*结论由规则引擎依据固定阈值给出，存在误报与漏报；最终研判应结合原始日志与 AI 报告。*\n")
	return b.String()
}

func entityTypeName(t string) string {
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

func sevLabel(s collect.Severity) string {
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

func internalTag(priv bool) string {
	if priv {
		return "（内网）"
	}
	return ""
}

func shortTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("01-02 15:04")
}

// cell makes text safe inside a Markdown table row.
func cell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(collect.Clip(s, 400))
}

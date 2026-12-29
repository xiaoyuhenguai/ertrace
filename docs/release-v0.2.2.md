# ertrace v0.2.2 发行说明

> 发布日期：2026-12-29 · 质量修复版 · MIT License

本版基于全链路 Linux 实机攻击场景与 Windows 真实主机包审计，修复 7 个缺陷（D27–D33），重点解决 Windows 网络连接乱码、账号启用状态恒为 false、隐藏账号误报与 Web 日志/持久化漏打包、漏报问题。

## 下载

| 平台 | 文件 | 说明 |
|---|---|---|
| Windows x64 | `ertrace.exe` | 双击即可运行；建议管理员身份 |
| Linux x86_64 | `ertrace-linux-amd64` | `chmod +x` 后运行；建议 root |
| Linux arm64 | `ertrace-linux-arm64` | 同上（ARM 服务器 / 树莓派） |

同一 Release 附 `SHA256SUMS`，下载后核对：

```sh
sha256sum -c SHA256SUMS
```

Windows 可用 `certutil -hashfile ertrace.exe SHA256` 与文件内容比对。

## 本次修复

### Windows

- **网络采集乱码**：TCP/UDP 表类与行结构体长度不匹配，导致 `network.json` 出现 `4.0.0.0:49320` 之类的乱码地址与空状态。改用 `TCP_TABLE_OWNER_PID_ALL` / `UDP_TABLE_OWNER_PID` 与精确的 24/12 字节行结构。
- **TCP 状态映射错位**：`LISTEN=2` 被显示成 `syn_sent`、`ESTAB=5` 显示成 `fin_wait2`。已按 Win32 `MIB_TCP_STATE` 枚举修正（close/listen/syn_sent/syn_recv/established/fin_wait1/fin_wait2/close_wait/closing/last_ack/time_wait/delete_tcb）。
- **账号 enabled 恒为 false**：`UF_ACCOUNTDISABLE` 误用 `0x0001`（`UF_SCRIPT`，正常账号都带），改为 `0x0002`。
- **隐藏账号误报**：Winlogon `SpecialAccounts\UserList` 中的沙箱服务账号（如 CodexSandbox）不再直接按 `hijack` 55 分打成 critical；`hidden_account` 改为 15 分弱特征，仅当该账号属于本地管理员组时追加劫持分。

### Linux

- **auth.log 丢弃计数漏计**：主日志被 30000 条上限截掉的事件数未计入 `sources[].dropped`，现完整统计（压力测试 70584 条事件保留 30000、dropped=40585）。
- **Web 访问日志未入包**：`logs/web/` 现在保存原始访问日志尾部（单文件 2 MB、最多 8 个），与 README 描述一致。
- **Web 目录下的 cron 持久化漏报**：新增 `cron_webroot`（35 分），识别 `/etc/cron.d`、用户 crontab 指向 `/var/www` 等 Web 目录脚本的持久化后门。

## 验证简介

- Linux 全链路场景（扫描/上传 Webshell → Temp 驻留 → cron×2 + systemd → SUID/sudoers → 管理员账号 + root 公钥 → SSH 爆破成功 → 反弹 shell/socat/ssh 隧道 → C2）在 0.2.2 下还原为 `critical`，15 个可疑实体与完整时间线全部命中，manifest 23 个文件 SHA256 零不一致。
- Windows 本机用户级痕迹模拟：Run 键、启动目录脚本、Temp 进程与 PSReadLine 历史均命中；隐藏的非管理员沙箱账号不再产生实体。
- 真实 DeepSeek 研判：`-max-tokens 16384` 可生成完整 `report_ai.md`，链路、持久化、账号与隧道还原准确。
- `go vet ./...` 与 `go test ./...` 通过。

## 已知局限

- 用户态工具：内核级 rootkit / Bootkit 只能给异常线索；不做内存扫描与镜像
- 没有病毒库 / 威胁情报：靠行为痕迹 + 规则 + AI 研判
- 未签名二进制：Windows SmartScreen / 杀软可能拦截
- Windows 文件扫描对单个根目录有 500 条候选上限，繁忙 Temp 目录可能提前截断（本轮实测观察项）
- `-evtx-native` 不提供事件的渲染 Message 字段，不支持旧版 `.evt`

## 使用边界

本工具只做**取证采集与辅助研判**，结论需结合现场与业务核实。请只对**已获授权**的主机采集；采集端离线，但 `report` 会把摘要发往你配置的模型接口，`-ip-info` 会把候选 IP 发往 ip-api.com。

# ertrace — 主机应急响应取证与溯源工具

`ertrace` 是一个**单文件、零依赖、便携**的应急响应采集与溯源工具：在被排查的主机上离线采集进程、网络、账号、持久化、执行痕迹、文件与日志，用内置规则引擎做初步研判并打包成证据包；分析人员再在联网机器上用 `ertrace report` 让大模型（DeepSeek）基于摘要写出溯源报告。

- **采集端全程离线**：不发起任何网络连接，适合被入侵、被监控或断网的主机。
- **仅标准库**：Go 编写、关闭 CGO、零第三方依赖，产物是单个可执行文件（约 8–10 MB）。
- **资源受控**：所有日志流式读取（只读尾部／按行），大文件不占内存；模块串行、各自限时；峰值内存写入 `manifest.json`。
- **只取证不处置**：不杀进程、不删文件、不改配置，避免破坏证据。

## 运行截图

**采集（被排查主机，全程离线）** — 逐模块采集、规则研判并打包证据包：

![采集运行](docs/images/run-collect.png)

**生成 AI 溯源报告（联网分析机）** — `ertrace report` 校验证据包、调用模型写报告：

![生成 AI 报告](docs/images/run-report.png)

**研判报告（`report_ai.md`）** — 结论与置信度、攻击时间线、待核实项：

![研判报告](docs/images/report-ai.png)

## 目录

```
ertrace/
  go.mod  main.go
  build.cmd  build.sh          构建脚本（三目标）
  internal/cli/                命令行、参数、流程编排
  internal/collect/            采集器（win_*.go / lin_*.go / parse_*.go 及单测）
  internal/analy/              规则引擎：IP 评分、实体评分、时间线、风险结论
  internal/report/             summary 预算裁剪、离线报告、DeepSeek 客户端、IP 归属地
  internal/report/ai/          OpenAI 兼容 SSE 客户端与提示词
  internal/bundle/             流式打包、解包、manifest 与 SHA256 校验
  internal/platform/           低优先级、峰值内存、控制台 UTF-8
```

## 下载

预编译二进制见 [Releases](https://github.com/xiaoyuhenguai/ertrace/releases)（不需要安装 Go）：

| 平台 | 文件 | 运行方式 |
|---|---|---|
| Windows x64 | `ertrace.exe` | 双击，或命令行 `ertrace.exe` |
| Linux x86_64 | `ertrace-linux-amd64` | `chmod +x` 后运行 |
| Linux arm64 | `ertrace-linux-arm64` | `chmod +x` 后运行 |

同一 Release 附 `SHA256SUMS`，可用 `sha256sum -c SHA256SUMS` 核对。

## 快速开始

### 1. 采集（在被排查的主机上）

无参数运行（可双击，Windows 下结束会等待回车）：

```bat
ertrace.exe
```

等价于 `ertrace collect`，默认输出到当前目录（不可写时输出到程序所在目录）：

```
ertrace_<主机名>_<日期_时间>.zip
ertrace_<主机名>_<日期_时间>.zip.sha256
```

建议**以管理员 / root 运行**，否则安全日志、其他用户的 `/proc/<pid>/environ`、计划任务等来源读不到，会列在 `manifest.json` 的 `skipped_items` 中。

```bat
ertrace.exe collect -o D:\case01 -days 7 -log-mb 20 -timeout 600
ertrace.exe collect -ioc known_iocs.txt -log-dir D:\extra_logs
```

### 2. 研判（在联网的分析机上）

把 zip 包拷回分析机，配置 API Key 后运行：

```sh
export DEEPSEEK_API_KEY=sk-...        # 或 -api-key，或程序同目录 config.json
ertrace report ertrace_HOST_20261226_031500.zip
```

- 自动解压到同目录的 `<包名>_report/`（或 `-o 目录`），**校验 manifest** 并报告不一致文件；
- 生成 `report_ai.md`（模型报告）；原有的 `report.md`（离线规则报告）保留不动；
- 也可直接对结果目录或 `summary.json` 调用：`ertrace report <目录 | summary.json>`；
- 支持 `-model`、`-no-thinking`、`-max-tokens`、`-ai-timeout`、`-ip-info`、`-quiet` 等参数；
- AI 调用失败时若已有部分输出仍会写盘，退出码 `2`；缺 Key 等直接错误退出码 `1`。

> 采集端不认识 `ai` 子命令：`ertrace ai` 会提示改用 `ertrace report`，避免在被采集主机上外联。

## 参数

### 采集参数（`collect` / 默认）

| 参数 | 默认 | 说明 |
|---|---|---|
| `-o dir` | 当前目录 | 输出目录 |
| `-days N` | 7 | 分析时间窗（天），`0` = 不限 |
| `-log-mb N` | 20 | 单个文本日志只流式读取尾部 N MB |
| `-budget-mb N` | 300 | 压缩包体积上限，超出按优先级跳过并记入 manifest |
| `-summary-tokens N` | 48 | `summary.json` 的 token 预算（单位：千） |
| `-raw-evtx` | 关 | 同时导出原始 Windows 事件日志（按时间窗、单日志限 64MB） |
| `-timeout N` | 600 | 总采集时间上限（秒），超时后未执行的模块记入跳过项 |
| `-scan-seconds N` | 45 | 文件系统 / Webshell 扫描时间上限（秒） |
| `-ioc file` | 无 | 已知 IOC 文件（每行一个 IP / 域名 / 哈希） |
| `-ignore file` | 无 | 忽略名单（每行一个子串或通配符；命中的对象不计入结论，并在报告中列出） |
| `-collectors list` | 全部 | 只采集指定模块，逗号分隔（如 `processes,network,events`；优先于 `-profile`） |
| `-profile name` | `full` | 采集档位：`full` 全量；`quick` 跳过 `files` / `history` / `exec_traces` |
| `-sigma dir` | 无 | Sigma 规则目录（`.yml` / `.yaml`），对事件、进程与命令历史做规则匹配 |
| `-evtx-native` | 关 | 直接解析本机 `.evtx` 文件读取事件日志（不调用 `wevtutil`） |
| `-log-dir dir` | 无 | 额外的日志目录（可重复） |
| `-keep` | 关 | 保留未压缩的工作目录（同目录补写 `manifest.json`） |
| `-quiet` | 关 | 不打印进度 |

### 分析参数（仅 `report`）

| 参数 | 默认 | 说明 |
|---|---|---|
| `-api-key key` | — | DeepSeek API Key（优先级：参数 > 环境变量 `DEEPSEEK_API_KEY` > `config.json`） |
| `-base-url url` | `https://api.deepseek.com` | OpenAI 兼容接口地址 |
| `-model name` | `deepseek-v4-pro` | 模型名（可换更便宜的模型） |
| `-no-thinking` | 关 | 关闭深度思考（更快、更便宜） |
| `-max-tokens N` | 8192 | 回答长度上限 |
| `-ai-timeout N` | 10m | AI 请求总超时 |
| `-ip-info` | 关 | 经 ip-api.com 查询候选攻击 IP 归属地（只发送候选 IP） |
| `-o dir` | 同目录 `<包名>_report` | 解压与输出目录 |
| `-quiet` | 关 | 不打印进度 |

### `config.json`（程序同目录，可选）

```json
{
  "api_key": "sk-...",
  "base_url": "https://api.deepseek.com",
  "model": "deepseek-v4-pro",
  "thinking": true,
  "max_tokens": 8192,
  "timeout_sec": 600,
  "days": 7,
  "log_mb": 20,
  "budget_mb": 300
}
```

## 输出物（证据包）

`ertrace_<主机名>_<时间>.zip`（流式 Deflate 写入，边压缩边算 SHA256）：

| 路径 | 内容 |
|---|---|
| `manifest.json` | 文件清单及 SHA256、采集参数、跳过 / 失败项、版本、主机、是否管理员、**峰值内存** |
| `report.md` | 离线规则研判报告（人可读） |
| `summary.json` | 规则分析后的精简摘要（约 48k token 预算，给 AI 或其它模型用） |
| `analysis.json` | 规则引擎完整结构化结论 |
| `timeline.csv` | 统一时间线（UTF-8 带 BOM，列：time, severity, kind, source, ip, user, message） |
| `findings/*.json` | 各模块原始结构化结果（processes / network / sessions / accounts / persistence / exec_traces / files / events / history / kernel / web / system） |
| `logs/` | 文本日志尾部、抽取后的事件、命令历史副本、Web 访问样本等 |
| `ai/`（`report` 生成） | 模型回复原文与 token 用量 |

分析机上 `ertrace report` 另产出：

- `report_ai.md`：AI 溯源报告（结论与置信度 → 攻击时间线 → 攻击源 IP → 恶意进程与文件 → 持久化与账号改动 → 入侵路径还原 → 待确认项 → 处置建议），末尾附完整性校验与用量说明；
- `ai/`：请求摘要原文、模型回复、用量；
- 可选 `summary_geo.json`（`-ip-info`）。

## 采集模块

所有模块输出统一结构：`{模块, 类别（对应杀伤链阶段）, 严重度, 置信度, 证据引用}`。

### Windows（原生 API + 仅 `wevtutil` 一个子进程）

| 模块 | 主要来源 | 针对的问题 |
|---|---|---|
| system | 系统版本、补丁、Defender / 防火墙状态、代理等 | 基础事实与防御状态 |
| processes | Toolhelp32 + `NtQuerySystemInformation` + PID 暴力探测三视图比对；路径、命令行（PEB）、父进程、所属用户、签名（`WinVerifyTrust`）、哈希 | 隐藏进程、名实不符、临时目录无签名进程、已删除仍在运行的进程 |
| network | TCP/UDP 表与 PID 映射、DNS 缓存、ARP、共享、hosts、代理、RDP 配置 | C2 外连、异常监听、DNS 劫持 |
| sessions | WTS API 登录会话 | RDP 入侵来源 |
| accounts | 本地用户、管理员组、时间窗内新增 / 启用账号 | 加账号后门 |
| persistence | Run/RunOnce、Winlogon、AppInit、IFEO、Active Setup、计划任务、服务与驱动、启动目录、GPO 脚本、WMI 事件订阅 | 自启动后门 |
| exec_traces | UserAssist、BAM、RunMRU、Shimcache、Amcache、Prefetch | 程序首次 / 最近执行时间线 |
| files | 投放目录（Temp、AppData、ProgramData、Public、回收站、Fonts、drivers…）时间窗内可执行 / 脚本 / 隐藏文件，限定范围 ADS 扫描，可疑文件 SHA256 | 落地木马、隐藏文件 |
| events | `wevtutil qe` 按 XPath 抽取 Security / System / PowerShell 4104 / 计划任务 / RDP / Defender / WMI / Sysmon / USB 等关键事件并流式解析；`-evtx-native` 改用内置 EVTX 解析器直读 `.evtx`，不依赖子进程 | 爆破与入口、进程创建、日志被清除、杀软告警 |
| history | 各用户 PowerShell PSReadLine 历史尾部 | 攻击者输入的命令 |

### Linux（直接读 `/proc`、`/etc`、`/var/log`；`journalctl` 可选）

| 模块 | 主要来源 | 针对的问题 |
|---|---|---|
| system | os-release、sshd 配置、SELinux/AppArmor、防火墙规则、登录脚本 PATH / 历史配置、sysctl、包管理变更、agent 枚举 | 基础事实与防御状态 |
| processes | `/proc` 遍历 + PID 探测、exe/cwd/cmdline/maps/environ、cgroup、memfd、`(deleted)` 映像 | 隐藏进程、临时 / 隐藏目录运行、LD_PRELOAD 注入 |
| network | `/proc/net/{tcp,udp,tcp6,udp6}` 及 fd→socket 归属、resolv.conf/hosts、ARP/路由、代理、共享、ssh 端口 | C2 外连、异常监听、DNS 篡改 |
| sessions | utmp（自动识别 384/400 字节记录）、systemd-logind sessions | 当前登录来源 |
| accounts | passwd/shadow/group、sudoers、authorized_keys 指纹、lastlog | 后门账号、提权配置、新增公钥 |
| persistence | systemd 单元与 drop-in、cron/at、rc.local、init.d、profile/bashrc、ld.so.preload、udev、xdg autostart、SSH 公钥与 forced command | 自启后门、隐藏执行 |
| kernel | `/proc/modules` vs `/sys/module` vs kallsyms、modprobe/core_pattern/uevent_helper、ld.so.preload、dmesg 尾部、taint | 隐藏内核模块线索 |
| files | /tmp /var/tmp /dev/shm 全量；系统目录内未知 SUID、隐藏项、近期无包归属 ELF、同名命令劫持；/dev 普通文件 | 挖矿与落地木马 |
| web | nginx/apache/tomcat/宝塔等访问日志尾部按 IP 聚合；Web 根目录脚本 Webshell 特征扫描 | Web 入侵入口与 Webshell |
| events | auth.log/secure/cron/messages/syslog/fail2ban（含轮转）、wtmp/btmp 二进制解析、无 auth 日志时读 journald | SSH 爆破与成功、sudo、账号变更 |
| history | 各用户 shell history 尾部（含 zsh 扩展历史） | 攻击者命令 |

## 规则引擎（离线）

- **攻击 IP 候选评分**：对外部 IP 累加失败登录（封顶）+ 同 IP 先失败后成功（高权重）+ RDP/会话来源 + Web 扫描 / 注入 / Webshell 访问 + 可疑进程外连 + root 远程登录；输出首末时间、针对账号、是否成功、证据列表。
- **实体评分**：进程、文件、持久化项 → 恶意候选（附依据）。
- **统一时间线**：跨模块合并显著事件，按时间排序（≤ 400 条），并同步导出 `timeline.csv`（列：time, severity, kind, source, ip, user, message）。
- **压误报**：单信号不直接判中危；可信数字签名对弱信号降权；忽略名单（`-ignore`）命中的对象不进入结论，且会在报告“已忽略对象”一节列出，避免“悄悄消失”。
- **Sigma 规则**：`-sigma dir` 加载社区或自写规则，匹配 Windows 事件（`EventID` / `Channel` / 事件 Data 字段）、进程（`Image` / `CommandLine` / `User` / `ParentImage`）与命令历史；每条规则聚合为一条 findings，高危以上参与风险结论。
- **原生 EVTX**：`internal/evtx` 纯 Go 解析 `.evtx`（BinXML 模板、替换值、嵌套事件数据），不调用 `wevtutil`，适合无法启动子进程或被终端防护拦截 `wevtutil` 的场景。
- **风险结论**：等级 + 置信度（多源一致 = 高；单一强证据 = 中；弱信号 = 低），明确标注为“规则引擎结论”，与 AI 报告区分。

## 资源与安全控制

1. **永不整读大文件**：`io.LimitReader`、尾部 seek 或流式逐行；子进程输出走管道逐行读取（单行上限 1 MB）。
2. gz 轮转日志流式解压，到上限即停。
3. 聚合用带上限的 map（超限并入“其他”或截断）；每通道事件有条数上限。
4. **流式打包**：`zip.Writer`（256 KB 缓冲）边压缩边算 SHA256；超预算按优先级跳过并记入 manifest。
5. **事件日志**：默认只导出抽取后的 JSON 事件；`-raw-evtx` 才带原始 `.evtx`，单日志 > 64 MB 只导时间窗，仍超限放弃。
6. **工具自身**：内存软上限（GC 兜底）、`GOMAXPROCS ≤ 2`、低优先级（Windows 低于正常、Linux nice 10）、模块串行、各自超时（默认 30–180 秒）、总超时。
7. 结束时在 `manifest.json` 记录峰值内存与所有跳过 / 失败项。

## 已知局限

- **用户态工具**：内核级 rootkit / Bootkit 只能给异常线索；不做内存扫描、不做内存镜像。
- **只溯源不处置**：不杀进程、不删文件、不改配置。
- **无病毒库 / 威胁情报**：依赖行为痕迹特征 + 规则 + AI 研判；离线时不会判定“已知恶意家族”。
- **权限**：非管理员 / 非 root 时部分来源读不到，会列入 `skipped_items`，建议提权运行。
- **杀软拦截**：未签名的 Go 二进制可能被 SmartScreen / 杀软拦截，属预期。
- **Linux 采集器**：解析逻辑有固定样本单测，三目标均可交叉编译；已在 Kali 2025.4 实机跑过 14 个场景（干净基线、Web 入侵、SSH 爆破、持久化、挖矿/C2、反取证、提权、内核线索、压力、非 root、横向、功能开关），基线 0 误报。不同发行版的系统自带 SUID 表、日志格式与 systemd 单元仍有差异，换发行版时建议先跑一次基线核对。
- **原生 EVTX / Sigma 子集**：`-evtx-native` 不提供事件的渲染 `Message` 字段，也不支持旧版 `.evt`；Sigma 引擎实现常用子集（字段修饰符、关键词、`and/or/not`、`1 of ...`），不支持聚合（`| count`）以及 `near` / `timeframe`。

## 构建与测试

要求 Go 1.26+（开发使用 Go 1.27.5），零第三方依赖，可离线构建（`GOPROXY=off`）。

```sh
./build.sh          # 或 Windows 下 build.cmd，可传版本号参数
```

产出：

- `dist/ertrace.exe`（windows/amd64）
- `dist/ertrace-linux-amd64`
- `dist/ertrace-linux-arm64`

测试：

```sh
go vet ./...
go test ./...
GOOS=linux go vet ./...
```

覆盖：事件/认证日志/Web 日志/wtmp/`/proc/net` 解析、Windows/Linux 路径与白名单规则、规则评分、summary 预算截断、打包预算、manifest 校验、SSE 客户端（本地 mock 服务），以及真实 EVTX 样本解析、Sigma 规则匹配、时间线 CSV 与采集模块选择。

CI 配置见 `.github/workflows/ci.yml`：在 Linux 上执行 `gofmt` 检查、`go vet`、`go test` 与三平台交叉编译。

## 说明

- 本工具只做**取证采集与辅助研判**，结论需结合现场与业务核实后再处置；`report_ai.md` 是模型基于摘要生成的参考意见，不等于定论。
- `-ip-info` 会把候选攻击 IP 发送到 ip-api.com；不指定时除 `report` 访问模型接口外不发任何外联。

## 许可证

MIT，见 [LICENSE](LICENSE)。

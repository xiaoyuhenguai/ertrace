# ertrace v0.2.1 发行说明

> 发布日期：2026-12-28 · 首个公开版本 · MIT License

`ertrace` 是一个**单文件、零依赖、便携**的主机应急响应取证与溯源工具：在被排查主机上**离线**采集进程、网络、账号、持久化、执行痕迹、文件与日志，用内置规则引擎做初步研判并打包成证据包；分析人员在联网的分析机上用 `ertrace report`，基于摘要由大模型（DeepSeek / OpenAI 兼容接口）写出溯源报告。

- 采集端不发起任何网络连接，适合被入侵、被监控或断网的主机
- Go 编写、CGO 关闭、仅标准库，产物是单个可执行文件（约 8 MB）
- 只取证不处置：不杀进程、不删文件、不改配置
- 所有日志流式读取；模块串行、各自限时，峰值内存写入 `manifest.json`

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

## 本次发布 v0.2.1

### 新增（0.2.0）

- **统一时间线** `timeline.csv`：每个证据包都包含，按时间排序；列：time / severity / kind / source / ip / user / message
- **采集模块选择**：`-collectors` 指定模块；`-profile quick|full` 预设档位
- **Sigma 规则引擎**：`-sigma dir` 加载 `.yml` / `.yaml` 规则，匹配事件、运行中进程与命令历史
- **原生 EVTX 解析**：`-evtx-native` 直接用内置解析器读 `.evtx`，不调用 `wevtutil`
- **忽略名单**：`-ignore file`，命中的对象不进结论、但在报告“已忽略对象”中列出
- MIT LICENSE / CHANGELOG / GitHub Actions CI

### 修复（0.2.1，Linux 实机测试发现）

- **network**：监听数量多于连接时数组下标越界 panic
- **files**：setuid 误判（所有 0600/0644/0750 文件被标 setuid）；已去重 merged-usr 重复遍历；补充扫描根隐藏目录、临时目录隐藏子目录与系统目录近期脚本
- **persistence**：systemd 规则不再把裸命令名当隐藏路径；发行版自带 drop-in 不再误报；`AuthorizedKeysFile` 只报一次；补充位置字段
- **events**：SSH 预认证断开不再被当失败登录（此前把响应者自己的 SSH 会话当爆破）；高危事件进入时间线；登录日志缺失/截断会报告；useradd shell 字段尾随逗号修正
- **accounts**：shadow 密码字段取列修正（空密码账号此前从未被发现）；补充 chattr +i、PAM 篡改、多个 UID 0 账号检测
- **kernel**：`/proc/kallsyms` 的 `[bpf]` 伪模块不再被当隐藏模块
- **processes / 评分**：隧道命令行（socat、ssh -L/-R/-D、ProxyCommand）与外部 IP 参数参与评分；响应者自己的 SSH 地址标记为 `self`
- **analy**：IP 首次/末次时间不再合并成末次；爆破→成功进入时间线；IOC 命中算强证据并抬高结论；超过阈值的来源地址不再摘要成“未发现”

## 快速使用

```sh
# 在被排查主机上（离线）
ertrace.exe                                  # 一键采集，默认最近 7 天
ertrace.exe collect -o D:\case01 -days 7     # 指定输出目录与时间窗
ertrace.exe collect -ioc known_iocs.txt -sigma rules/

# 在联网的分析机上（校验包 + 规则研判 + 大模型报告）
set DEEPSEEK_API_KEY=sk-...
ertrace.exe report ertrace_HOST_20261228_031500.zip
```

证据包里有 `manifest.json`（文件清单 + SHA256 + 跳过项 + 峰值内存）、`report.md`（规则研判）、`summary.json`、`analysis.json`、`timeline.csv`、`findings/*.json` 与 `logs/`；分析端另生成 `report_ai.md`。

完整参数、采集模块表与规则说明见仓库 `README.md`。

## 已知局限

- 用户态工具：内核级 rootkit / Bootkit 只能给异常线索；不做内存扫描与镜像
- 没有病毒库 / 威胁情报：靠行为痕迹 + 规则 + AI 研判
- 未签名二进制：Windows SmartScreen / 杀软可能拦截
- Sigma 引擎实现常用子集（字段修饰符、通配符、and/or/not、`1 of ...`），不支持聚合与 `near` / `timeframe`
- `-evtx-native` 不提供事件的渲染 Message 字段，不支持旧版 `.evt`

## 使用边界

本工具只做**取证采集与辅助研判**，结论需结合现场与业务核实。请只对**已获授权**的主机采集；采集端离线，但 `report` 会把摘要发往你配置的模型接口，`-ip-info` 会把候选 IP 发往 ip-api.com。

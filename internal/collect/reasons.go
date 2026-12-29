package collect

// Flag is one named trait of a process, file, autostart entry or account: how
// it is described to the reader and how much it adds to the score.
type Flag struct {
	Text string
	W    int
	Conf Confidence
}

// The four tables below are the single source of truth for trait names: the
// collectors emit the names, the rule engine looks up the weight. A name that
// is spelled one way by a collector and another way here would be scored as
// zero without anyone noticing, so a test checks every name the collectors use.

// ProcFlags maps a process trait (set by the collectors) to text and weight.
var ProcFlags = map[string]Flag{
	"hidden_process":         {"未出现在进程枚举列表中(疑似隐藏进程)", 100, ConfHigh},
	"system_name_wrong_path": {"系统进程名却运行在非系统路径", 60, ConfHigh},
	"masquerade":             {"进程名仿冒系统进程", 60, ConfMedium},
	"exe_missing":            {"镜像文件已被删除但进程仍在运行", 55, ConfHigh},
	"exe_replaced":           {"可执行文件已被新版本替换(包升级后未重启)", 10, ConfLow},
	"unsigned_system_dir":    {"系统目录下的无签名可执行文件", 60, ConfHigh},
	"bad_sig_system_dir":     {"系统目录下签名无效的文件", 55, ConfHigh},
	"multi_instance":         {"单实例系统进程出现多个副本", 60, ConfHigh},
	"network_share_exe":      {"从网络共享路径运行", 50, ConfHigh},
	"name_image_mismatch":    {"进程名与镜像文件名不一致", 45, ConfHigh},
	"risky_cmdline":          {"命令行包含攻击特征", 45, ConfMedium},
	"temp_dir":               {"从临时/公共可写目录运行", 35, ConfMedium},
	"programdata_dir":        {"从数据目录(/var、/opt、ProgramData)运行", 15, ConfLow},
	"unsigned":               {"无数字签名", 12, ConfMedium},
	"user_dir":               {"从用户可写目录运行", 10, ConfLow},
	"untrusted_sig":          {"签名证书链不受信任", 8, ConfLow},
	"non_ascii_name":         {"进程名含非 ASCII 字符(同形字符风险)", 8, ConfLow},
	"kernel_thread_with_exe": {"命令行为空但存在可执行文件(伪装内核线程或隐匿参数)", 50, ConfMedium},
	"memfd":                  {"从匿名内存(memfd)执行", 55, ConfHigh},
	"ld_preload":             {"进程环境含 LD_PRELOAD 注入", 70, ConfHigh},
	"hidden_dir":             {"可执行文件位于隐藏目录", 30, ConfMedium},
	"ld_preload_system":      {"进程环境含 LD_PRELOAD(系统库)", 20, ConfLow},
	"tunnel_cmdline":         {"命令行含端口转发/隧道特征", 35, ConfMedium},
	"external_peer_cmdline":  {"网络工具命令行指向外部 IP 地址", 30, ConfMedium},
}

// PersistFlags maps an autostart entry's trait to text and weight.
var PersistFlags = map[string]Flag{
	"winlogon_hijack":         {"Winlogon 关键值被改写", 60, ""},
	"hijack":                  {"劫持类持久化(IFEO/AppInit/静默退出/隐藏账号)", 55, ""},
	"hidden_account":          {"隐藏账号(登录界面不可见，需结合账号权限判断)", 15, ""},
	"wmi_subscription":        {"WMI 永久事件订阅(脚本/命令消费者)", 55, ""},
	"risky_command":           {"启动命令含攻击特征", 45, ""},
	"temp_target":             {"指向临时/公共可写目录", 40, ""},
	"startup_script":          {"启动目录中的可执行程序/脚本", 25, ""},
	"wmi_consumer":            {"WMI 事件订阅(写日志/发系统事件)", 20, ""},
	"driver_outside_system":   {"驱动不在系统目录", 18, ""},
	"untrusted_target":        {"目标签名证书链不受信任", 12, ""},
	"unsigned_target":         {"目标文件无数字签名", 12, ""},
	"writable_target":         {"目标位于用户可写目录", 12, ""},
	"wmi_filter":              {"WMI 事件过滤器", 8, ""},
	"recent":                  {"创建/修改时间在分析时间窗内", 10, ""},
	"missing_target":          {"目标文件已不存在(可能已被清理)", 8, ""},
	"unquoted_service_path":   {"服务路径未加引号且含空格", 6, ""},
	"ld_preload_file":         {"存在 /etc/ld.so.preload 全局注入", 70, ""},
	"ld_preload_system":       {"ld.so.preload 预加载了系统库目录下的文件", 30, ""},
	"cron_temp":               {"定时任务指向临时/隐藏目录", 45, ""},
	"cron_webroot":            {"定时任务指向 Web 目录中的脚本", 35, ""},
	"systemd_temp":            {"systemd 单元指向临时/隐藏目录", 45, ""},
	"systemd_dropin":          {"通过 drop-in 覆盖了系统服务的启动命令", 25, ""},
	"rc_download":             {"启动脚本含下载执行/反弹 shell 特征", 50, ""},
	"ssh_key_recent":          {"authorized_keys 近期被修改", 35, ""},
	"ssh_authorized_keys_odd": {"sshd AuthorizedKeysFile 被改为异常路径", 60, ""},
}

// FileReasons maps why a file was reported to text and weight.
var FileReasons = map[string]Flag{
	"script_in_temp":       {"可执行脚本位于临时目录", 12, ""},
	"script_hidden_dir":    {"隐藏目录中的可执行脚本", 30, ""},
	"hidden_exec":          {"隐藏目录中的可执行文件", 30, ""},
	"temp_exec":            {"可执行文件位于临时目录", 15, ""},
	"hidden_file":          {"带隐藏属性", 25, ""},
	"hidden_name":          {"点号隐藏命名", 20, ""},
	"ads":                  {"存在 NTFS 备用数据流(ADS)", 40, ""},
	"script_in_system_dir": {"系统目录近期新增的可执行脚本", 45, ""},
	"recent_system_binary": {"系统目录近期新增/修改的非系统所属二进制", 45, ""},
	"recent_vendor_binary": {"系统目录近期新增/修改的第三方二进制", 10, ""},
	"masquerade_name":      {"文件名仿冒系统程序", 45, ""},
	"unsigned_exec":        {"无数字签名的可执行文件", 10, ""},
	"untrusted_sig":        {"签名证书链不受信任", 15, ""},
	"webshell_signature":   {"内容命中 Webshell 特征", 65, ""},
	"webshell_suspicious":  {"脚本含可疑的动态执行特征", 30, ""},
	"shell_name":           {"文件名是常见 Webshell 名称", 40, ""},
	"script_in_upload":     {"上传/静态目录中的脚本文件", 40, ""},
	"suid_unknown":         {"非白名单 SUID 程序", 50, ""},
	"writable_script":      {"用户可写目录中的脚本文件", 12, ""},
	"lookalike_command":    {"与系统命令同名的可疑路径", 50, ""},
	"hidden_system_dir":    {"系统目录下的隐藏目录/文件", 30, ""},
	"deleted_but_running":  {"文件已被删除但仍被进程占用", 50, ""},
	"writable_exec":        {"用户可写目录中的可执行文件", 8, ""},
	"world_writable":       {"系统目录中所有用户可写的可执行文件", 40, ""},
}

// AccountFlags maps an account's trait to text and weight.
var AccountFlags = map[string]Flag{
	"uid0_duplicate":               {"UID 为 0 的非 root 账号", 70, ""},
	"new_admin_account":            {"分析时间窗内出现的管理员账号", 55, ""},
	"created_recent":               {"账号配置文件在分析时间窗内创建", 30, ""},
	"dollar_suffixed":              {"用户名以 $ 结尾(仿冒机器账号的经典后门手法)", 30, ""},
	"valid_shell_system":           {"系统账号被赋予了登录 shell", 30, ""},
	"password_not_required":        {"账号被设置为无需密码", 20, ""},
	"nopasswd_sudo":                {"可免密 sudo", 20, ""},
	"backdoor_like_name":           {"名称类似常见后门账号", 10, ""},
	"admin_password_never_expires": {"管理员账号口令永不过期", 8, ""},
}

// Score of a list of trait names, ignoring names without a weight.
func flagScore(table map[string]Flag, names []string) int {
	n := 0
	for _, k := range names {
		n += table[k].W
	}
	return n
}

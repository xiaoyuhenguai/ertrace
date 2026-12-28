package collect

import (
	"bufio"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ownPID identifies this process in records that name the client process.
var ownPID = strconv.Itoa(os.Getpid())

// rawEvent holds the fields of one Windows event record as emitted by wevtutil.
type rawEvent struct {
	Provider, EventSource  string
	Channel, Computer, SID string
	EventID                int
	Time                   time.Time
	RecordID, ProcessID    string
	Message                string            // rendered text, only with RenderedXml
	Data                   []kv              // EventData values, in order
	User                   map[string]string // UserData leaf elements
}

type kv struct{ K, V string }

// ChanSpec describes one bounded query against an event channel.
type ChanSpec struct {
	Name   string
	IDs    []int
	Filter string // extra XPath predicate appended after the EventID clause
	Cap    int    // max events kept
	Render bool   // ask for RenderedXml (adds the human-readable message)
}

// WinChannels lists the queries ertrace runs against the event log. Channels
// missing on a host (e.g. Sysmon) are skipped at run time.
func WinChannels() []ChanSpec {
	return []ChanSpec{
		{Name: "Security", IDs: []int{4624, 4625, 4648, 4672, 4688, 4697, 4698, 4699, 4700, 4702, 4719, 4720, 4722, 4723, 4724, 4725, 4726, 4728, 4732, 4735, 4738, 4740, 4756, 1102, 5140, 5145, 6416}, Cap: 24000},
		{Name: "Security", IDs: []int{4776}, Filter: ` and EventData[Data[@Name='Error Code']!='0x0']`, Cap: 4000},
		{Name: "System", IDs: []int{7045, 7040, 104, 1074, 6005, 6006, 6008, 6009, 41, 12, 13, 16, 17, 27}, Cap: 5000, Render: true},
		{Name: "Microsoft-Windows-Kernel-General", IDs: []int{12, 13, 16, 17}, Cap: 1000},
		{Name: "Microsoft-Windows-PowerShell/Operational", IDs: []int{4103, 4104}, Cap: 4000},
		{Name: "Windows PowerShell", IDs: []int{400, 403, 600, 800}, Cap: 1500},
		{Name: "Microsoft-Windows-TaskScheduler/Operational", IDs: []int{101, 106, 129, 140, 141, 142, 200, 201}, Cap: 3000},
		{Name: "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", IDs: []int{1148, 1149}, Cap: 3000},
		{Name: "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", IDs: []int{21, 22, 23, 24, 25, 39, 40}, Cap: 3000},
		{Name: "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational", IDs: []int{98, 131, 140, 162, 226}, Cap: 3000},
		{Name: "Microsoft-Windows-Windows Defender/Operational", IDs: []int{1006, 1007, 1015, 1116, 1117, 1118, 1119, 5001, 5004, 5007, 5010, 5012, 5013}, Cap: 3000, Render: true},
		{Name: "Microsoft-Windows-WMI-Activity/Operational", IDs: []int{5857, 5858, 5859, 5860, 5861}, Cap: 1500},
		{Name: "Microsoft-Windows-Sysmon/Operational", IDs: []int{1, 3, 5, 6, 8, 9, 11, 12, 13, 15, 16, 17, 18, 22, 25}, Cap: 16000},
		{Name: "Microsoft-Windows-WinRM/Operational", IDs: []int{91, 142, 161, 162, 168, 800}, Cap: 1000},
		{Name: "Microsoft-Windows-DriverFrameworks-UserMode/Operational", IDs: []int{2003, 2010, 2100, 2101, 2102}, Cap: 1500, Render: true},
		{Name: "Microsoft-Windows-Kernel-PnP/Configuration", IDs: []int{400, 410, 411, 420}, Cap: 1500},
		{Name: "Microsoft-Windows-Winlogon/Operational", IDs: []int{7001, 7002}, Cap: 1500},
		{Name: "Application", IDs: []int{1000, 1001, 1002, 1026, 11707, 11708, 11724, 1033, 1035, 1040}, Cap: 2500, Render: true},
		{Name: "Microsoft-Windows-Bits-Client/Operational", IDs: []int{3, 4, 5, 59, 60, 61}, Cap: 1000, Render: true},
		{Name: "Microsoft-Windows-WindowsUpdateClient/Operational", IDs: []int{19, 20, 25, 43, 44}, Cap: 800},
		{Name: "Microsoft-Windows-CodeIntegrity/Operational", IDs: []int{3033, 3076, 3077, 3089}, Cap: 800},
		{Name: "Microsoft-Windows-User Profile Service/Operational", IDs: []int{1530, 1534}, Cap: 500},
	}
}

// XPath builds the wevtutil query for a spec; windowMs limits how far back to
// look (0 = whole log).
func (s ChanSpec) XPath(windowMs int64) string {
	ids := make([]string, len(s.IDs))
	for i, id := range s.IDs {
		ids[i] = "EventID=" + strconv.Itoa(id)
	}
	inner := "(" + strings.Join(ids, " or ") + ")" + s.Filter
	if windowMs > 0 {
		inner += " and TimeCreated[timediff(@SystemTime) <= " + strconv.FormatInt(windowMs, 10) + "]"
	}
	return "*[System[" + inner + "]]"
}

// ChannelTag shortens a channel name to what a reader recognizes: "Sysmon",
// "PowerShell", "Windows Defender", or the bare name for the classic logs.
func ChannelTag(name string) string {
	if name == "" {
		return "EventLog"
	}
	name = strings.TrimPrefix(name, "Microsoft-Windows-")
	if i := strings.IndexByte(name, '/'); i >= 0 {
		name = name[:i]
	}
	return name
}

// ParseWinEventStream reads a stream of concatenated <Event> documents and
// hands each to fn. It is a pull tokenizer, so a huge export is never held in
// memory and long fields are clipped as they accumulate.
func ParseWinEventStream(r io.Reader, fn func(*rawEvent) error) error {
	dec := xml.NewDecoder(bufio.NewReaderSize(r, 128<<10))
	var (
		stack    []string
		cur      *rawEvent
		text     []byte
		dataName string
	)
	const textCap = 8192
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			text = text[:0]
			if t.Name.Local == "Event" && len(stack) == 1 {
				cur = &rawEvent{}
				continue
			}
			if cur == nil {
				continue
			}
			switch strings.Join(stack, "/") {
			case "Event/System/Provider":
				cur.Provider, cur.EventSource = attr(t, "Name"), attr(t, "EventSourceName")
			case "Event/System/TimeCreated":
				cur.Time, _ = time.Parse(time.RFC3339Nano, attr(t, "SystemTime"))
			case "Event/System/Security":
				cur.SID = attr(t, "UserID")
			case "Event/System/Execution":
				cur.ProcessID = attr(t, "ProcessID")
			case "Event/EventData/Data":
				dataName = attr(t, "Name")
			}
		case xml.CharData:
			if cur != nil && len(text) < textCap {
				s := []byte(t)
				if room := textCap - len(text); len(s) > room {
					s = s[:room]
				}
				text = append(text, s...)
			}
		case xml.EndElement:
			if cur != nil {
				v := strings.TrimSpace(string(text))
				switch strings.Join(stack, "/") {
				case "Event":
					if err := fn(cur); err != nil {
						return err
					}
					cur = nil
				case "Event/System/EventID":
					cur.EventID, _ = strconv.Atoi(v)
				case "Event/System/EventRecordID":
					cur.RecordID = v
				case "Event/System/Channel":
					cur.Channel = v
				case "Event/System/Computer":
					cur.Computer = v
				case "Event/EventData/Data":
					name := dataName
					if name == "" {
						name = fmt.Sprintf("Data%d", len(cur.Data)+1)
					}
					cur.Data = append(cur.Data, kv{name, Clip(v, 4096)})
				case "Event/RenderingInfo/Message":
					cur.Message = Clip(strings.Join(strings.Fields(v), " "), 600)
				default:
					path := strings.Join(stack, "/")
					if strings.HasPrefix(path, "Event/UserData/") && len(stack) >= 3 && v != "" {
						if cur.User == nil {
							cur.User = map[string]string{}
						}
						if len(cur.User) < 40 {
							cur.User[stack[len(stack)-1]] = Clip(v, 4096)
						}
					}
				}
			}
			if n := len(stack); n > 0 {
				stack = stack[:n-1]
			}
		}
	}
}

func attr(t xml.StartElement, name string) string {
	for _, a := range t.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// val returns the value of a named EventData/UserData field; "-" counts as empty.
func (r *rawEvent) val(key string) string {
	for _, d := range r.Data {
		if d.K == key {
			return notDash(d.V)
		}
	}
	return notDash(r.User[key])
}

func (r *rawEvent) first(keys ...string) (string, string) {
	for _, k := range keys {
		if v := r.val(k); v != "" {
			return k, v
		}
	}
	return "", ""
}

// ip picks the source address a record is about, never a loopback address.
func (r *rawEvent) ip() string {
	if _, v := r.first("IpAddress", "IPAddress", "Address", "SourceIp", "DestinationIp", "ClientIP",
		"SourceNetworkAddress", "RemoteAddress", "SourceAddress", "Param3", "param3", "TargetIp"); v != "" {
		return ipStr(v)
	}
	for _, d := range r.Data {
		if ip := ipStr(d.V); ip != "" {
			return ip
		}
	}
	return ""
}

func ipStr(s string) string {
	ip := ParseIP(s)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

func notDash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func userName(domain, user string) string {
	if domain != "" && user != "" {
		return domain + `\` + user
	}
	return user
}

// RiskSev maps a heuristic score onto a severity.
func RiskSev(score int) Severity {
	switch {
	case score >= 70:
		return SevCritical
	case score >= 40:
		return SevHigh
	case score >= 15:
		return SevMedium
	case score >= 5:
		return SevLow
	}
	return SevInfo
}

// NormalizeWinEvent turns a raw record into the common Event shape, applying
// per-event knowledge of what matters and how severe it is. It returns nil for
// records with no security value (routine service logons).
func NormalizeWinEvent(r *rawEvent, sidName func(string) string) *Event {
	tag, id := ChannelTag(r.Channel), r.EventID
	e := &Event{T: r.Time, Src: tag + "/" + strconv.Itoa(id), Kind: "other", Sev: SevInfo, Rec: r.RecordID, Data: map[string]string{}}
	if r.Computer != "" {
		e.Host = r.Computer
	}
	// put records the first present key among keys and returns its value.
	put := func(keys ...string) string {
		for _, k := range keys {
			if v := r.val(k); v != "" {
				e.Data[k] = Clip(v, 300)
				return v
			}
		}
		return ""
	}
	putAll := func(max int) {
		for _, d := range r.Data {
			if len(e.Data) >= max {
				return
			}
			if v := notDash(d.V); v != "" {
				e.Data[d.K] = Clip(v, 240)
			}
		}
	}
	actor := func() string {
		return userName(put("SubjectDomainName"), put("SubjectUserName"))
	}

	switch tag {
	case "Security":
		if !securityEvent(r, id, e, put, actor) {
			return nil
		}
	case "System":
		systemEvent(r, id, e, put)
	case "PowerShell":
		psEvent(r, id, e, put, false)
	case "Windows PowerShell":
		psEvent(r, id, e, put, true)
	case "TaskScheduler":
		if !taskEvent(r, id, e, put) {
			return nil
		}
	case "TerminalServices-RemoteConnectionManager":
		user, ip := put("Param1", "param1"), put("Param3", "param3")
		put("Param2", "param2")
		e.Kind, e.Sev, e.User, e.IP = "rdp_auth_ok", SevMedium, user, ipStr(ip)
		e.Msg = fmt.Sprintf("RDP 用户认证成功 账号=%s 来源=%s", dash(user), dash(e.IP))
	case "TerminalServices-LocalSessionManager":
		user, ip := put("User"), put("Address")
		put("SessionID")
		verbs := map[int]string{21: "RDP 会话登录", 22: "RDP 会话开始断开", 23: "RDP 影子会话", 24: "RDP 会话断开", 25: "RDP 会话重新连接", 39: "RDP 会话断开通知", 40: "RDP 会话连接"}
		e.Kind, e.Sev, e.User, e.IP = "rdp_session", SevLow, user, ipStr(ip)
		e.Msg = fmt.Sprintf("%s 账号=%s 来源=%s", verbs[id], dash(user), dash(e.IP))
	case "RemoteDesktopServices-RdpCoreTS":
		putAll(8)
		e.IP = r.ip()
		switch id {
		case 131, 162:
			e.Kind, e.Msg = "rdp_conn", "RDP 客户端建立连接 来源="+dash(e.IP)
		case 98:
			e.Kind, e.Msg = "rdp_conn", "RDP 客户端活跃 来源="+dash(e.IP)
		case 140:
			e.Kind, e.Msg = "rdp_conn", "RDP 连接断开 来源="+dash(e.IP)
		default:
			e.Msg = "RDP 传输事件 来源=" + dash(e.IP)
		}
	case "Windows Defender":
		defenderEvent(r, id, e, putAll)
	case "WMI-Activity":
		if r.val("ClientProcessId") == ownPID {
			return nil // ertrace's own subscription query
		}
		op := put("Operation", "PossibleCause")
		put("ResultCode", "ClientProcessId", "NamespaceName", "User", "CorrelationId")
		e.Kind, e.Msg = "wmi_activity", Clip(op+" "+r.Message, 400)
		e.Sev = SevLow
		// Writing or invoking a filter or consumer is what leaves a permanent
		// subscription behind. Merely querying or watching those classes is
		// what management agents do all day.
		if HasAny(op, "EventConsumer", "__EventFilter", "FilterToConsumerBinding") && HasAny(op, "PutInstance", "ExecMethod", "DeleteInstance", "PutClass") {
			e.Kind, e.Sev = "wmi_subscription", SevMedium
		} else if HasAny(op, "Win32_Process", "ExecMethod") && HasAny(op, "Create", "ExecMethod") {
			e.Sev = SevMedium
		}
	case "Sysmon":
		sysmonEvent(r, id, e, put)
	case "WinRM":
		putAll(10)
		e.Kind, e.Msg, e.Sev = "winrm", "WinRM 请求 "+Clip(r.Message, 240), SevLow
		if id == 91 || id == 162 {
			e.Sev = SevMedium
		}
	case "DriverFrameworks-UserMode":
		putAll(6)
		e.Kind, e.Msg = "usb", "USB/设备事件 "+Clip(r.Message, 200)
	case "Kernel-PnP":
		put("DeviceInstanceId", "DriverName", "DriverVersion", "DriverProvider", "DriverInbox", "DriverClass", "DriverDate", "DriverVersionId", "Status")
		e.Kind, e.Msg = "device", "设备加载 "+Clip(r.Message, 200)
	case "Winlogon":
		put("UserSid", "SessionId", "Flags", "Error", "DisplayName")
		e.Kind = "session_logoff"
		if id == 7001 {
			e.Kind = "session_logon"
		}
		if e.User == "" {
			e.User = r.val("UserSid")
		}
		e.Msg = "Winlogon: " + e.Kind + " 账号=" + dash(e.User)
	case "Application":
		applicationEvent(r, id, e, put)
	case "Bits-Client":
		putAll(6)
		e.Kind, e.Msg = "bits", "BITS 传输任务 "+Clip(r.Message, 240)
	case "WindowsUpdateClient":
		putAll(6)
		e.Kind, e.Msg = "update", "系统更新 "+Clip(r.Message, 240)
	case "CodeIntegrity":
		if id == 3089 {
			return nil // signature details of another record; meaningless on its own
		}
		putAll(8)
		// Security products and drivers fail the Windows signing level all day;
		// what stands out is code loaded from a user-writable location.
		image := r.val("FileNameBuffer")
		if image == "" {
			image = r.Message
		}
		e.Kind, e.Sev = "code_integrity", SevInfo
		if WritableWinPath(image) {
			e.Sev = SevMedium
		}
		e.Msg = "代码完整性: " + Clip(r.Message, 240)
	default:
		putAll(8)
		e.Msg = Clip(r.Message, 240)
	}

	if e.User == "" && r.SID != "" && sidName != nil {
		e.User = sidName(r.SID)
	}
	if len(e.Data) == 0 && r.Message != "" {
		e.Data["msg"] = Clip(r.Message, 400)
	}
	return e
}

// securityEvent fills e for a Security-channel record and reports whether the
// record is worth keeping.
func securityEvent(r *rawEvent, id int, e *Event, put func(...string) string, actor func() string) bool {
	switch id {
	case 4624:
		lt := put("LogonType")
		user := put("TargetUserName")
		switch {
		case lt == "0" || lt == "4" || lt == "5" || lt == "11", strings.HasPrefix(user, "DWM-"), strings.HasPrefix(user, "UMFD-"):
			return false // routine service/background logons
		}
		e.Kind = "logon_ok"
		e.User = userName(r.val("TargetDomainName"), user)
		e.IP = ipStr(put("IpAddress"))
		e.Host = r.val("WorkstationName")
		put("TargetDomainName", "WorkstationName", "AuthenticationPackageName", "ProcessName", "ImpersonationLevel", "ElevatedToken", "TargetLogonId")
		e.Msg = fmt.Sprintf("登录成功 类型=%s 账号=%s 来源=%s 认证=%s", dash(lt), dash(e.User), dash(e.IP), dash(r.val("AuthenticationPackageName")))
		if lt == "10" && e.IP != "" {
			e.Sev = SevLow // an RDP logon from the network
		}
	case 4625:
		lt := put("LogonType")
		e.Kind, e.Sev = "logon_fail", SevLow
		e.User = userName(r.val("TargetDomainName"), put("TargetUserName"))
		e.IP, e.Host = ipStr(put("IpAddress")), r.val("WorkstationName")
		put("TargetDomainName", "WorkstationName", "FailureReason", "SubStatus", "Status", "ProcessName", "AuthenticationPackageName")
		e.Msg = fmt.Sprintf("登录失败 类型=%s 账号=%s 来源=%s 原因=%s 子状态=%s",
			dash(lt), dash(e.User), dash(e.IP), dash(r.val("FailureReason")), dash(r.val("SubStatus")))
	case 4648:
		e.Kind = "logon_explicit"
		a := actor()
		e.User = userName(r.val("TargetDomainName"), put("TargetUserName"))
		put("TargetServerName", "TargetInfo", "ProcessName", "IpAddress")
		e.Msg = fmt.Sprintf("显式凭据登录 操作者=%s 目标账号=%s 目标服务=%s 进程=%s", a, dash(e.User), dash(r.val("TargetServerName")), dash(r.val("ProcessName")))
	case 4672:
		e.Kind = "privilege_assign"
		e.User = actor()
		put("PrivilegeList")
		e.Msg = "特殊权限分配(管理员级登录) 账号=" + e.User
	case 4688:
		e.Kind = "proc_create"
		e.User = actor()
		proc := put("NewProcessName")
		put("CommandLine", "ParentProcessName", "TokenElevationType", "MandatoryLabel")
		hits, score := CmdRisk(r.val("CommandLine") + " " + proc)
		e.Sev = RiskSev(score)
		e.Msg = fmt.Sprintf("进程创建 账号=%s 进程=%s 父进程=%s 命令行=%s", e.User, proc, dash(r.val("ParentProcessName")), Clip(r.val("CommandLine"), 400))
		if len(hits) > 0 {
			e.Msg += " 特征=" + strings.Join(hits, ",")
		}
	case 4697, 4698, 4699, 4700, 4702:
		kinds := map[int]string{4697: "service_install", 4698: "task_create", 4699: "task_delete", 4700: "task_enable", 4702: "task_update"}
		e.Kind, e.Sev, e.User = kinds[id], SevMedium, actor()
		name := put("TaskName", "ServiceName")
		put("TaskContent", "ServiceFileName", "ServiceType", "ServiceStartType", "ServiceAccount")
		e.Msg = fmt.Sprintf("%s 操作者=%s 名称=%s 内容=%s", e.Kind, e.User, name, Clip(r.val("TaskContent")+r.val("ServiceFileName"), 300))
	case 4720, 4722, 4723, 4724, 4725, 4726, 4738:
		verbs := map[int]string{4720: "创建账号", 4722: "启用账号", 4723: "更改自身密码", 4724: "重置密码", 4725: "禁用账号", 4726: "删除账号", 4738: "修改账号属性"}
		e.Kind, e.User = "account_change", actor()
		target := put("TargetUserName", "SamAccountName")
		put("SubjectDomainName", "DisplayName", "NewUacValue", "PrimaryGroupId", "HomeDirectory", "ScriptPath", "UserAccountControl", "UserWorkstations", "PasswordLastSet", "AccountExpires")
		e.Sev = SevMedium
		if id == 4720 || id == 4726 {
			e.Sev = SevHigh
		}
		e.Msg = fmt.Sprintf("%s 操作者=%s 目标账号=%s", verbs[id], e.User, target)
	case 4728, 4732, 4735, 4756:
		e.Kind, e.User = "group_change", actor()
		group := put("TargetUserName", "TargetDomainName")
		member := put("MemberName", "MemberSid")
		e.Sev = SevMedium
		if IsAdminGroupName(group) {
			e.Sev = SevHigh
		}
		e.Msg = fmt.Sprintf("加入组 操作者=%s 成员=%s 组=%s", e.User, member, group)
	case 4740:
		e.Kind, e.Sev = "account_lockout", SevInfo
		target := put("TargetUserName")
		e.Msg = "账号被锁定 " + target
	case 4719, 4717:
		e.Kind, e.Sev = "audit_policy_change", SevMedium
		put("CategoryId", "SubcategoryId", "SubcategoryGuid", "AuditPolicyChanges")
		e.Msg = "审计策略被修改 " + e.Msg
	case 1102:
		e.Kind, e.Sev, e.Msg = "log_cleared", SevCritical, "安全日志被清除"
	case 5140, 5145:
		e.Kind, e.Sev = "share_access", SevLow
		e.IP = ipStr(put("IpAddress"))
		e.User = userName(r.val("AccountDomain"), put("AccountName", "UserName"))
		share := put("ShareName")
		put("RelativeTargetName", "IpPort", "AccessMask", "AccessReason")
		if id == 5145 && WriteAccessMask(r.val("AccessMask")) {
			e.Sev = SevMedium
		}
		e.Msg = fmt.Sprintf("共享访问 账号=%s 来源=%s 共享=%s 对象=%s", dash(e.User), dash(e.IP), share, dash(r.val("RelativeTargetName")))
	case 6416:
		e.Kind, e.Sev = "device_connect", SevLow
		put("DeviceId", "DeviceDescription", "VendorIds", "CompatibleIds", "LocationInformation", "Manufacturer", "FriendlyName", "ClassId")
		e.Msg = "新设备接入 " + Clip(r.val("DeviceDescription")+" "+r.val("DeviceId"), 200)
	case 4776:
		e.Kind, e.Sev = "ntlm_fail", SevLow
		e.User = userName(r.val("DomainName"), put("TargetUserName"))
		e.Host = r.val("Workstation")
		put("Workstation", "Error Code", "ProcessId")
		e.Msg = fmt.Sprintf("NTLM 验证失败 账号=%s 主机=%s 错误码=%s", dash(e.User), dash(e.Host), dash(r.val("Error Code")))
	default:
		e.Msg = Clip(r.Message, 240)
	}
	return true
}

func systemEvent(r *rawEvent, id int, e *Event, put func(...string) string) {
	switch id {
	case 7045:
		e.Kind, e.Sev = "service_install", SevMedium
		name := put("ServiceName")
		img := put("ImagePath")
		put("ServiceType", "StartType", "AccountName")
		_, score := CmdRisk(img)
		if score >= 15 || WritableWinPath(img) {
			e.Sev = SevHigh
		}
		e.Msg = fmt.Sprintf("安装服务 名称=%s 映像=%s 启动类型=%s 账号=%s", name, img, dash(r.val("StartType")), dash(r.val("AccountName")))
	case 7040:
		e.Kind, e.Sev = "service_starttype", SevLow
		name := put("ServiceName")
		put("StartType", "AccountName")
		if svcProtected(name) {
			e.Sev = SevHigh
		}
		e.Msg = fmt.Sprintf("服务启动类型变更 名称=%s 启动类型=%s", name, dash(r.val("StartType")))
	case 104:
		e.Kind, e.Sev, e.Msg = "log_cleared", SevCritical, "系统/应用日志被清除"
	case 1074:
		e.Kind = "shutdown_request"
		p := []string{put("param1"), put("param2"), put("param3"), put("param4"), put("param5"), put("param6"), put("param7")}
		e.User = p[6]
		e.Msg = fmt.Sprintf("重启/关机请求 进程=%s(%s) 原因=%s(%s) 注释=%s 用户=%s", p[0], p[1], p[2], p[3], Clip(p[5], 100), p[6])
	case 6005, 6006, 6009:
		e.Kind = "event_log_state"
		e.Msg = map[int]string{6005: "事件日志服务启动(开机)", 6006: "事件日志服务停止(关机)", 6009: "操作系统版本启动标记"}[id]
	case 6008:
		e.Kind, e.Sev, e.Msg = "unexpected_shutdown", SevLow, "上次关机是意外的(断电/崩溃)"
	case 41:
		e.Kind, e.Sev, e.Msg = "unexpected_shutdown", SevMedium, "系统在未正常关机的情况下重启(内核电源事件 41)"
	case 12, 13:
		e.Kind, e.Msg = "os_start", "操作系统启动"
		if id == 13 {
			e.Kind, e.Msg = "os_stop", "操作系统关闭"
		}
	case 16:
		// Windows clears the access history of loaded hives itself, at logoff
		// and on a schedule; the record says nothing about tampering.
		e.Kind, e.Msg = "hive_history_cleared", "注册表配置单元访问历史被清理(系统例行维护)"
	case 17:
		e.Kind, e.Msg = "hive_history_update", "注册表访问跟踪配置变更"
	case 27:
		e.Kind = "boot_type"
		put("BootType")
		if r.val("BootType") == "1" || r.val("BootType") == "0x1" {
			e.Kind, e.Sev, e.Msg = "recovery_boot", SevMedium, "系统以恢复模式启动(可能存在离线操作)"
		} else {
			e.Msg = "启动类型 " + dash(r.val("BootType"))
		}
	default:
		e.Msg = Clip(r.Message, 240)
	}
}

func psEvent(r *rawEvent, id int, e *Event, put func(...string) string, classic bool) {
	if classic {
		put("HostName", "HostVersion", "HostId", "HostApplication", "EngineVersion", "ScriptName", "CommandLine")
		cmd := r.val("HostApplication") + " " + r.val("CommandLine")
		hits, score := CmdRisk(cmd)
		e.Kind, e.Sev = "ps_engine", RiskSev(score)
		e.Msg = "PowerShell 引擎活动 命令=" + Clip(cmd, 400)
		if len(hits) > 0 {
			e.Msg += " 特征=" + strings.Join(hits, ",")
		}
		return
	}
	text := r.val("ScriptBlockText")
	if text == "" {
		text = r.val("Payload")
	}
	put("Path", "MessageNumber", "MessageTotal", "ContextInfo")
	hits, score := ScriptRisk(text)
	e.Kind, e.Sev = "script_block", RiskSev(score)
	e.Data["script"] = Clip(strings.Join(strings.Fields(text), " "), 2000)
	e.Msg = fmt.Sprintf("PowerShell 脚本块 %s/%s 路径=%s", dash(r.val("MessageNumber")), dash(r.val("MessageTotal")), dash(r.val("Path")))
	if len(hits) > 0 {
		e.Msg += " 特征=" + strings.Join(hits, ",")
	} else {
		e.Msg += " 摘要=" + Clip(strings.Join(strings.Fields(text), " "), 200)
	}
}

// taskEvent fills e for a TaskScheduler record and reports whether the record
// is worth keeping: the platform's own tasks run and re-register all day.
func taskEvent(r *rawEvent, id int, e *Event, put func(...string) string) bool {
	name := put("TaskName")
	platform := strings.HasPrefix(strings.ToLower(name), `\microsoft\`)
	if platform && (id == 200 || id == 201) {
		return false
	}
	e.User = put("UserContext")
	content := put("TaskContent")
	action := put("ActionName")
	put("ResultCode", "InstanceId", "TaskInstanceId")
	// Score what the task runs, never the definition's XML: its schema
	// namespace alone reads as a URL.
	cmd := action
	if cmd == "" {
		cmd = taskCommand(content)
	}
	_, score := CmdRisk(cmd)
	if WritableWinPath(cmd) {
		score += 20
	}
	e.Kind, e.Sev = "task", SevLow
	if score >= 25 {
		e.Sev = SevMedium
	}
	if score >= 40 {
		e.Sev = SevHigh
	}
	if platform && score < 40 {
		e.Sev = SevInfo
	}
	verbs := map[int]string{101: "任务启动失败", 106: "注册计划任务", 129: "创建计划任务", 140: "更新计划任务", 141: "禁用计划任务", 142: "删除计划任务", 200: "任务动作开始", 201: "任务动作完成"}
	e.Msg = fmt.Sprintf("%s 任务=%s 用户=%s 动作=%s", verbs[id], name, dash(e.User), Clip(action, 200))
	if content != "" && (id == 106 || id == 129) {
		e.Data["content"] = Clip(content, 2000)
		e.Msg += " 定义=" + Clip(content, 300)
	}
	return true
}

func defenderEvent(r *rawEvent, id int, e *Event, putAll func(int)) {
	putAll(20)
	e.Msg = "Defender: " + Clip(strings.TrimSpace(r.val("Threat Name")+" "+r.val("Path")+" "+r.Message), 400)
	switch id {
	case 1116:
		e.Kind, e.Sev = "av_detect", SevCritical
	case 1117, 1118, 1119:
		e.Kind, e.Sev = "av_action", SevHigh
		if a := r.val("Action Success"); a != "" && a != "TRUE" && a != "0x0" {
			e.Msg = "Defender 处置失败! " + e.Msg
		}
	case 1006, 1015:
		e.Kind, e.Sev = "av_scan", SevMedium
	case 5001:
		e.Kind, e.Sev = "av_disabled", SevHigh
	case 5004:
		e.Kind, e.Sev = "av_config", SevMedium
	case 5007:
		e.Kind, e.Sev = "av_config", SevMedium
		if HasAny(e.Msg, "DisableRealtimeMonitoring", "DisableAntiSpyware", "DisableBehaviorMonitoring", "DisableIOAVProtection", "DisableScriptScanning") && !HasAny(e.Msg, "0x0") {
			e.Sev = SevHigh
		}
	case 5010:
		e.Kind, e.Sev = "av_disabled", SevMedium
	case 5012:
		e.Kind, e.Sev = "av_config", SevMedium
	case 5013:
		e.Kind, e.Sev = "av_exclusion", SevMedium
	}
}

func sysmonEvent(r *rawEvent, id int, e *Event, put func(...string) string) {
	switch id {
	case 1:
		e.Kind = "proc_create"
		image, cmd := put("Image"), put("CommandLine")
		put("ParentImage", "ParentCommandLine", "IntegrityLevel", "Hashes", "OriginalFileName", "CurrentDirectory", "UtcTime")
		e.User = r.val("User")
		hits, score := CmdRisk(cmd)
		if WritableWinPath(image) {
			score += 20
			hits = append(hits, "user_writable_path")
		}
		e.Sev = RiskSev(score)
		if e.Sev == SevInfo {
			e.Sev = SevLow
		}
		e.Msg = fmt.Sprintf("进程创建 账号=%s 进程=%s 命令行=%s 父进程=%s", dash(e.User), image, Clip(cmd, 300), dash(r.val("ParentImage")))
		if len(hits) > 0 {
			e.Msg += " 特征=" + strings.Join(hits, ",")
		}
	case 3:
		e.Kind, e.Sev = "network_conn", SevLow
		put("Image", "DestinationHostname", "DestinationPort", "Protocol", "Initiated", "SourceIp", "SourceHostname", "User", "SourcePort")
		if r.val("Initiated") == "true" {
			e.IP = ipStr(r.val("DestinationIp"))
		} else {
			e.IP = ipStr(r.val("SourceIp"))
		}
		e.Msg = fmt.Sprintf("网络连接 进程=%s 目标=%s:%s 协议=%s", r.val("Image"), dash(r.val("DestinationIp")), dash(r.val("DestinationPort")), dash(r.val("Protocol")))
	case 5:
		e.Kind, e.Msg = "process_end", "进程结束 "+r.val("Image")
	case 6:
		e.Kind, e.Sev = "driver_load", SevLow
		img := put("ImageLoaded")
		put("Hashes", "Signed", "Signature", "SignatureStatus")
		if r.val("Signed") == "false" || WritableWinPath(img) {
			e.Sev = SevMedium
		}
		e.Msg = "驱动加载 " + img + " 签名=" + dash(r.val("SignatureStatus"))
	case 8:
		e.Kind, e.Sev = "remote_thread", SevMedium
		src, dst := put("SourceImage"), put("TargetImage")
		put("NewThreadId", "SourceUser", "TargetUser", "StartModule")
		if HasAny(dst, "lsass", "winlogon", "csrss", "services.exe", "explorer.exe") || HasAny(src, "chrome", "msedge", "firefox", "winword", "excel", "powerpnt", "outlook") {
			e.Sev = SevHigh
		}
		e.Msg = "远程线程注入 源=" + src + " 目标=" + dst
	case 9:
		e.Kind, e.Msg = "raw_disk_read", "原始磁盘读取 "+r.val("Image")
	case 11:
		name := put("TargetFilename")
		put("Image")
		if interestingFileWin(name) {
			e.Kind, e.Sev = "file_create", SevLow
			if WritableWinPath(name) {
				e.Sev = SevMedium
			}
			e.Msg = "文件创建 " + name + " 进程=" + r.val("Image")
		} else {
			e.Msg = "文件创建 " + name
		}
	case 12, 13:
		obj := put("TargetObject")
		put("EventType", "Details", "Image")
		if InterestingRegKey(obj) {
			e.Kind, e.Sev = "registry_set", SevMedium
			e.Msg = "注册表变更 " + obj + " 值=" + Clip(r.val("Details"), 200)
		} else {
			e.Msg = "注册表变更 " + Clip(obj, 200)
		}
	case 15:
		e.Kind, e.Sev = "ads_create", SevMedium
		name := put("TargetFilename")
		put("Hash", "RuleName")
		e.Msg = "创建备用数据流(ADS) " + name
	case 16, 17, 18:
		e.Kind, e.Sev = "sysmon_state", SevLow
		if id == 18 {
			e.Kind, e.Sev = "sysmon_stopped", SevHigh
		}
		e.Msg = "Sysmon 服务状态变更 " + Clip(r.Message, 200)
	case 22:
		e.Kind, e.Msg = "dns_query", "DNS 查询 "+r.val("QueryName")+" 进程="+r.val("Image")
		put("QueryName", "QueryResults", "QueryStatus", "Image")
	case 25:
		e.Kind, e.Sev, e.Msg = "process_tampering", SevCritical, "进程篡改事件 "+Clip(r.Message, 200)
	default:
		e.Msg = Clip(r.Message, 240)
	}
}

func applicationEvent(r *rawEvent, id int, e *Event, put func(...string) string) {
	switch id {
	case 1000, 1001, 1002, 1026:
		e.Kind, e.Msg = "app_crash", "应用崩溃/错误 "+Clip(r.Message, 300)
		put("AppName", "AppPath", "ModulePath", "ModuleName", "ProcessId", "EventName", "P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8")
		path := r.val("AppPath")
		if path == "" {
			path = r.val("P7")
		}
		if WritableWinPath(path) || WritableWinPath(r.val("AppName")) {
			e.Sev = SevLow
		}
	case 11707, 11708, 11724, 1033, 1035, 1040:
		e.Kind = "software_install"
		put("ProductName", "ProductCode", "UserCode", "SessionID", "InstalledBy", "Action")
		e.Msg = "软件安装/卸载 " + Clip(r.Message, 300)
	default:
		e.Msg = Clip(r.Message, 240)
	}
}

var (
	taskCommandRe   = regexp.MustCompile(`(?is)<Command>(.*?)</Command>`)
	taskArgumentsRe = regexp.MustCompile(`(?is)<Arguments>(.*?)</Arguments>`)
)

// taskCommand pulls the program and its arguments out of a task definition.
func taskCommand(content string) string {
	if content == "" {
		return ""
	}
	cmd, args := "", ""
	if m := taskCommandRe.FindStringSubmatch(content); m != nil {
		cmd = html.UnescapeString(m[1])
	}
	if m := taskArgumentsRe.FindStringSubmatch(content); m != nil {
		args = html.UnescapeString(m[1])
	}
	return strings.TrimSpace(cmd + " " + args)
}

// svcProtected names security-relevant services whose start type should not change.
func svcProtected(name string) bool {
	switch strings.ToLower(name) {
	case "windefend", "wscsvc", "wuauserv", "sense", "securityhealthservice", "mpssvc", "eventlog",
		"sgrmbroker", "wdnisam", "bam", "diagtrack", "sysmon", "sysmon64":
		return true
	}
	return false
}

// IsAdminGroupName reports privileged groups whose membership matters.
func IsAdminGroupName(group string) bool {
	g := strings.ToLower(group)
	for _, n := range []string{"administrators", "domain admins", "remote desktop users", "backup operators",
		"server operators", "account operators", "print operators", "enterprise admins", "schema admins",
		"hyper-v administrators", "organization management", "replicator", "dcom users", "winrmremotingwmiusers"} {
		if strings.Contains(g, n) {
			return true
		}
	}
	return false
}

// InterestingRegKey flags registry paths commonly used for persistence.
func InterestingRegKey(obj string) bool {
	o := strings.ToLower(obj)
	for _, k := range []string{`\run`, `\runonce`, `\runservices`, `\appinit_dlls`, `\image file execution options`, `\silentprocessexit`,
		`\winlogon`, `\userinit`, `\shell`, `\services\`, `\lsa`, `\authentication\credential providers`, `\gina`, `\taskman`,
		`\vmapplet`, `\appsetup`, `\startup`, `\windows nt\currentversion\windows`, `\windows nt\currentversion\winlogon`,
		`\scriptleturl`, `\settings\run`, `\environment`, `\drivers\`, `\command processor`, `\msdtc`, `\networkprovider`, `\lsa\pki`, `\shellexecutehooks`} {
		if strings.Contains(o, k) {
			return true
		}
	}
	return false
}

// interestingFileWin flags file names worth keeping when watching file creation.
func interestingFileWin(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".msi", ".msp", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".jar", ".xml", ".job":
		return true
	}
	return false
}

// WritableWinPath reports Windows locations where an unprivileged user (or
// malware) can write, which legitimate system software rarely runs from.
func WritableWinPath(p string) bool {
	s := strings.ToLower(p)
	s = strings.TrimPrefix(s, `\??\`)
	s = strings.TrimPrefix(s, "\\??\\")
	for _, m := range []string{`\temp\`, `\appdata\`, `\programdata\`, `\users\public\`, `\downloads\`, `\desktop\`, `\documents\`,
		`\recycle.bin`, `\windows\fonts\`, `\perflogs\`, `\inetpub\`, `\www\`, `\htdocs\`} {
		if strings.Contains(s, m) {
			return true
		}
	}
	base := filepath.Base(s)
	if strings.HasPrefix(base, ".") || strings.Contains(s, `\.\`) {
		return true
	}
	return strings.HasPrefix(s, `\\`) // network share
}

// SystemWinPath reports core Windows directories.
func SystemWinPath(p string) bool {
	s := strings.ToLower(p)
	return strings.HasPrefix(s, `c:\windows\system32`) || strings.HasPrefix(s, `c:\windows\syswow64`) || strings.HasPrefix(s, `c:\windows\systemapps`) ||
		strings.HasPrefix(s, `c:\windows\immersivecontrolpanel`) || strings.HasPrefix(s, `c:\program files`) || strings.HasPrefix(s, `c:\program files (x86)`)
}

// TempWinPath is the subset of writable locations that are almost never
// legitimate. ProgramData is not in it: installed software keeps services
// there, so it only counts as user-writable.
func TempWinPath(p string) bool {
	s := strings.ToLower(p)
	for _, m := range []string{`\temp\`, `\tmp\`, `\users\public\`, `\downloads\`, `\desktop\`, `\recycle.bin`, `\windows\fonts\`, `\perflogs\`, `\inetpub\`, `\debug\`} {
		if strings.Contains(s, m) {
			return true
		}
	}
	return strings.HasPrefix(s, `\\`)
}

// ProgramDataWinPath reports a program running from the machine-wide data
// area, where any user can create folders. Legitimate services live there too,
// so this is only meaningful together with a missing signature.
func ProgramDataWinPath(p string) bool {
	return strings.Contains(strings.ToLower(p), `\programdata\`)
}

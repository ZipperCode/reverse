import type { SettingTranslation } from "../../types";

export const toolsSettingsZhCN: Record<string, SettingTranslation> = {
	"ida.enabled": {
		label: "IDA Pro",
		description: "在 IDA Pro（idalib）中打开用 `read` 读取的可执行文件，并启用 `ida` 工具；未找到 IDA 安装时不生效",
	},
	"ida.python": {
		label: "IDA Python",
		description: "可导入 ida_domain 和 idapro 的 Python 解释器；留空自动检测",
	},
	"ida.installDir": {
		label: "IDA 安装目录",
		description: "包含 libidalib 的目录，导出为 IDADIR；留空自动检测（$IDADIR、ida-config.json、标准安装路径）",
	},
	"ida.maxOpen": {
		label: "IDA 最大打开数据库数",
		description:
			"每个项目同时打开的 IDA 数据库上限（reverse ps 中的 reverse.ida.* 守护进程）；再打开一个时会保存并关闭最久未使用的空闲数据库",
		options: {
			"2": { label: "2" },
			"4": { label: "4" },
			"8": { label: "8" },
			"16": { label: "16" },
		},
	},
	"ida.idleCloseSec": {
		label: "IDA 空闲关闭超时",
		description: "空闲超过这么多秒后保存并关闭 IDA 数据库（0 = 从不）；重新打开时 exec 命名空间会重置",
		options: {
			"0": { label: "从不" },
			"300": { label: "5 分钟" },
			"900": { label: "15 分钟" },
			"1800": { label: "30 分钟" },
			"3600": { label: "1 小时" },
		},
	},
	"tools.artifactSpillThreshold": {
		label: "产物溢出阈值（KB）",
		description: "超过此大小的工具输出会保存为产物；尾部保持内联",
		options: {
			"1": { label: "1 KB", description: "约 250 token" },
			"2.5": { label: "2.5 KB", description: "约 625 token" },
			"5": { label: "5 KB", description: "约 1.25K token" },
			"10": { label: "10 KB", description: "约 2.5K token" },
			"20": { label: "20 KB", description: "约 5K token" },
			"30": { label: "30 KB", description: "约 7.5K token" },
			"50": { label: "50 KB", description: "默认；约 12.5K token" },
			"75": { label: "75 KB", description: "约 19K token" },
			"100": { label: "100 KB", description: "约 25K token" },
			"200": { label: "200 KB", description: "约 50K token" },
			"500": { label: "500 KB", description: "约 125K token" },
			"1000": { label: "1 MB", description: "约 250K token" },
		},
	},
	"tools.artifactTailBytes": {
		label: "产物尾部大小（KB）",
		description: "输出溢出到产物时保持内联的尾部内容大小",
		options: {
			"1": { label: "1 KB", description: "约 250 token" },
			"2.5": { label: "2.5 KB", description: "约 625 token" },
			"5": { label: "5 KB", description: "约 1.25K token" },
			"6": { label: "6 KB", description: "默认；约 1.5K token" },
			"10": { label: "10 KB", description: "约 2.5K token" },
			"20": { label: "20 KB", description: "约 5K token" },
			"50": { label: "50 KB", description: "约 12.5K token" },
			"100": { label: "100 KB", description: "约 25K token" },
			"200": { label: "200 KB", description: "约 50K token" },
		},
	},
	"tools.artifactHeadBytes": {
		label: "产物头部大小（KB）",
		description: "输出溢出到产物时与尾部一起保持内联的头部内容大小（中间省略）。0 禁用——仅保留尾部。",
		options: {
			"0": { label: "0 KB", description: "禁用；仅截断尾部" },
			"1": { label: "1 KB", description: "约 250 token" },
			"2.5": { label: "2.5 KB", description: "约 625 token" },
			"5": { label: "5 KB", description: "约 1.25K token" },
			"6": { label: "6 KB", description: "默认；约 1.5K token" },
			"10": { label: "10 KB", description: "约 2.5K token" },
			"20": { label: "20 KB", description: "约 5K token" },
			"50": { label: "50 KB", description: "约 12.5K token" },
			"100": { label: "100 KB", description: "约 25K token" },
			"200": { label: "200 KB", description: "约 50K token" },
		},
	},
	"tools.outputMaxColumns": {
		label: "输出列上限",
		description:
			"流式工具输出（bash、python、js eval）和 `read` 的每行字节上限。超过此宽度的行会被省略号截断；到下一个换行符之前的剩余字节会被丢弃。0 禁用。",
		options: {
			"0": { label: "关闭", description: "无每行上限" },
			"256": { label: "256", description: "紧凑" },
			"512": { label: "512" },
			"768": { label: "768", description: "默认" },
			"1024": { label: "1024" },
			"2048": { label: "2048" },
			"4096": { label: "4096", description: "宽松" },
		},
	},
	"tools.artifactTailLines": {
		label: "产物尾部行数",
		description: "输出溢出到产物时保持内联的尾部内容最大行数",
		options: {
			"50": { label: "50 行", description: "约 250 token" },
			"100": { label: "100 行", description: "约 500 token" },
			"250": { label: "250 行", description: "约 1.25K token" },
			"500": { label: "500 行", description: "默认；约 2.5K token" },
			"1000": { label: "1000 行", description: "约 5K token" },
			"2000": { label: "2000 行", description: "约 10K token" },
			"5000": { label: "5000 行", description: "约 25K token" },
		},
	},
	"tools.artifactMaxBytes": {
		label: "产物文件上限（MB）",
		description:
			"为工具输出保存的单个产物文件落盘上限（含截断标记）。超出上限的输出会保留开头与最近的尾部，并在中间插入截断标记。0 = 不限制。",
		options: {
			"0": { label: "不限制", description: "保存完整输出" },
			"4": { label: "4 MB", description: "默认" },
			"16": { label: "16 MB" },
			"64": { label: "64 MB" },
			"256": { label: "256 MB" },
			"1024": { label: "1 GB" },
		},
	},
	"tools.artifactSessionMaxBytes": {
		label: "会话产物总预算（MB）",
		description:
			"单次会话内工具输出日志落盘的累计预算上限。耗尽后后续工具输出仍保持有界内联并附带显式预算告警，不再继续写入新的捕获日志。0 = 不限制。",
		options: {
			"0": { label: "不限制", description: "不设会话累计上限" },
			"16": { label: "16 MB" },
			"32": { label: "32 MB" },
			"64": { label: "64 MB", description: "默认" },
			"128": { label: "128 MB" },
			"256": { label: "256 MB" },
			"512": { label: "512 MB" },
			"1024": { label: "1 GB" },
		},
	},
	"todo.enabled": {
		label: "待办",
		description: "启用 todo 工具以跟踪任务",
	},
	"todo.reminders": {
		label: "待办提醒",
		description: "提醒代理在停止前完成待办",
	},
	"todo.remindersMax": {
		label: "待办提醒上限",
		description: "放弃前的最大待办提醒次数",
		options: {
			"1": { label: "1 次提醒" },
			"2": { label: "2 次提醒" },
			"3": { label: "3 次提醒" },
			"5": { label: "5 次提醒" },
		},
	},
	"todo.eager": {
		label: "自动创建待办",
		description: "第一条消息后推动自动创建待办列表的强度",
		options: {
			default: { label: "默认", description: "由模型决定；不自动创建待办列表" },
			preferred: { label: "偏好", description: "在第一条消息时建议创建待办列表（提醒，不强制）" },
			always: { label: "始终", description: "在第一条消息时强制创建完整的待办列表" },
		},
	},
	"tasks.todoClearDelay": {
		label: "待办自动清除延迟",
		description: "已完成或放弃的待办从待办组件中移除前的延迟",
		options: {
			"0": { label: "立即" },
			"60": { label: "1 分钟", description: "默认" },
			"300": { label: "5 分钟" },
			"900": { label: "15 分钟" },
			"1800": { label: "30 分钟" },
			"3600": { label: "1 小时" },
			"-1": { label: "从不" },
		},
	},
	"glob.enabled": {
		label: "Glob",
		description: "启用 glob 工具以进行基于通配符的文件查找",
	},
	"grep.enabled": {
		label: "Grep",
		description: "启用 grep 工具以进行正则内容搜索",
	},
	"grep.contextBefore": {
		label: "Grep 前置上下文",
		description: "每个 grep 匹配前的上下文行数",
		options: {
			"0": { label: "0 行" },
			"1": { label: "1 行" },
			"2": { label: "2 行" },
			"3": { label: "3 行" },
			"5": { label: "5 行" },
		},
	},
	"grep.contextAfter": {
		label: "Grep 后置上下文",
		description: "每个 grep 匹配后的上下文行数",
		options: {
			"0": { label: "0 行" },
			"1": { label: "1 行" },
			"2": { label: "2 行" },
			"3": { label: "3 行" },
			"5": { label: "5 行" },
			"10": { label: "10 行" },
		},
	},
	"astGrep.enabled": {
		label: "AST Grep",
		description: "启用 ast_grep 工具以进行结构化 AST 搜索",
	},
	"astEdit.enabled": {
		label: "AST Edit",
		description: "启用 ast_edit 工具以进行结构化 AST 重写",
	},
	"find.enabled": {
		label: "Find（语义搜索）",
		description:
			"启用 find 工具：用自然语言搜索文件和行范围，由评判模型角色判断。auto 仅在评判角色解析为原生 TypeSafe jev 模型时启用",
		options: {
			auto: { label: "自动", description: "当评判角色解析为原生 TypeSafe jev 模型时启用" },
			on: { label: "开启", description: "无论评判角色解析为哪个模型都始终启用" },
			off: { label: "关闭", description: "禁用 find 工具" },
		},
	},
	"debug.enabled": {
		label: "调试",
		description: "启用 debug 工具以进行基于 DAP 的调试",
	},
	"launch.enabled": {
		label: "服务",
		description: "启用命名 bash 服务和 proc:// 监管，用于共享的长时间运行项目进程",
	},
	"speechgen.enabled": {
		label: "语音生成",
		description: "启用 tts 工具以进行设备端（Kokoro）或 xAI Grok Voice 语音文件合成",
	},
	"generate_image.enabled": {
		label: "生成图片",
		description: "启用 generate_image 工具（文生图生成和编辑）。当 tools.commands 开启时以工具命令形式暴露。",
	},
	"computer.enabled": {
		label: "计算机",
		description: "启用可脚本化的宿主桌面 eval 前奏（截图、输入、辅助功能）",
	},
	"ratchet.enabled": {
		label: "Ratchet",
		description: "启用 ratchet eval/hillclimb 前奏；/ratchet 会为当前会话开启它",
	},
	"archive.enabled": {
		label: "归档",
		description: "启用只读 archive eval 前奏：提示历史、最近项目、过往会话和回顾",
	},
	"computer.display": {
		label: "计算机显示器",
		description: "活动窗口所在显示器（active）、所有显示器（all），或原生显示器 ID",
	},
	"computer.maxWidth": {
		label: "计算机截图宽度",
		description: "截图最大宽度（像素）",
	},
	"computer.maxHeight": {
		label: "计算机截图高度",
		description: "截图最大高度（像素）",
	},
	"computer.backgroundFallback": {
		label: "计算机后台回退策略",
		description:
			"当窗口输入的后台路由不可用时的处理方式：在接管模式下重新运行并将焦点切回你的应用（macOS；其他平台为普通接管），或者拒绝执行，同时阻止代理自行切到前台或打开 macOS 菜单",
		options: {
			takeover: {
				label: "接管",
				description:
					"在该次调用期间短暂将目标窗口切到前台，随后将焦点切回你的应用（macOS 上即使你持续输入也能恢复）",
			},
			refuse: {
				label: "拒绝",
				description:
					"使该调用失败；不进行任何焦点接管，同时代理自身的接管、置顶、激活式打开、桌面输入以及 macOS 菜单（上下文菜单、弹出菜单和菜单按钮；打开时会占用键盘）也会被拒绝",
			},
		},
	},
	"images.questionTimeoutMs": {
		label: "图片提问超时",
		description:
			"read 的 ?q= 图片提问背后的视觉模型调用的每请求超时（毫秒）。卡住的提供商会快速失败并报超时错误，而不是阻塞到手动中止。设为 0 禁用超时。",
		options: {
			"0": { label: "禁用" },
			"60000": { label: "1 分钟" },
			"120000": { label: "2 分钟" },
			"180000": { label: "3 分钟" },
			"300000": { label: "5 分钟" },
		},
	},
	"checkpoint.enabled": {
		label: "检查点/回退",
		description: "启用 checkpoint 和 rewind 工具以进行上下文检查点",
	},
	"fetch.enabled": {
		label: "读取 URL",
		description: "允许 read 工具抓取并处理 URL",
	},
	"vault.enabled": {
		label: "Obsidian 仓库",
		description:
			"启用 vault:// 内部 URL，通过 Obsidian CLI 读取和编辑 Obsidian 仓库内容。禁用时拒绝 vault:// 解析，并从系统提示中省略 vault:// 条目。",
	},
	"github.enabled": {
		label: "GitHub CLI",
		description:
			"启用 github 工具（基于 op 的分派，用于仓库、议题、拉取请求、差异、搜索、检出、推送和 Actions 监视工作流）",
	},
	"github.cache.enabled": {
		label: "GitHub 视图缓存",
		description: "将渲染后的议题/PR 视图输出缓存到 ~/.reverse/cache/github-cache.db，使重复读取无需开销",
	},
	"github.cache.softTtlSec": {
		label: "GitHub 缓存软 TTL",
		description: "在此窗口内直接返回缓存的议题/PR 视图行（秒；默认 5 分钟）",
	},
	"github.cache.hardTtlSec": {
		label: "GitHub 缓存硬 TTL",
		description: "超过软 TTL 后返回缓存行并在后台刷新；超过硬 TTL 后丢弃（秒；默认 7 天）",
	},
	"web_search.enabled": {
		label: "网络搜索",
		description: "启用 web_search 工具以获取实时网络结果",
	},
	"security.enabled": {
		label: "安全",
		description: "启用 REVERSE 原生安全扫描规划、执行以及只读 security:// 资源命名空间",
	},
	"ask.enabled": {
		label: "询问",
		description: "启用 ask 工具以向用户提出交互式问题",
	},
	"tools.intentTracing": {
		label: "意图跟踪",
		description: "要求代理在执行每个工具调用前描述其意图",
	},
	"tools.abortOnFabricatedResult": {
		label: "伪造工具结果时中止",
		description:
			"使用带内工具调用时，若模型在轮次中途开始幻觉工具结果，立即停止模型。禁用则让模型完成生成并丢弃伪造的续写。",
	},
	"tools.speculativeExecution.enabled": {
		label: "实验性推测执行",
		description:
			"启用可安全丢弃的首批范围：通过直接 read 调用和嵌套 eval 进行经过验证的本地读取。网络请求、提供商补全和实时文件系统写入不在此基线内。",
	},
	"tools.speculativeExecution.maxInFlight": {
		label: "推测执行并发数",
		description: "正常分派前允许并发运行的经过验证的本地读取数量上限。",
		options: {
			"1": { label: "1 个操作" },
			"2": { label: "2 个操作" },
			"3": { label: "3 个操作" },
			"4": { label: "4 个操作" },
		},
	},
	"tools.maxTimeout": {
		label: "工具最大超时",
		description: "代理可为任何工具设置的最大超时秒数（0 = 不限制）",
		options: {
			"0": { label: "不限制" },
			"30": { label: "30 秒" },
			"60": { label: "60 秒" },
			"120": { label: "120 秒" },
			"300": { label: "5 分钟" },
			"600": { label: "10 分钟" },
		},
	},
	"async.enabled": {
		label: "异步执行",
		description: "启用异步 bash 命令和后台任务执行",
	},
	"async.printWake": {
		label: "作业结果唤醒打印模式",
		description:
			"在打印模式（-p、--mode json）下，最后一条提示结束后若本次运行的后台作业仍在活动，则保持运行，并在每个作业产生结果时于同一会话中启动新轮次；当不再有待处理作业或结果时退出。关闭：打印模式在完成提示后立即退出并取消运行中的作业",
	},
	"async.widgets": {
		label: "实时作业小组件",
		description:
			"在等待卡片、作业胶囊和作业面板中，为每个运行中的后台作业绘制实时小组件（根据其输出生成的图表、进度条、状态网格）。`widget` 模型角色（默认：`smol`）会为每个作业编写一份规范；后续更新无需再次调用模型",
	},
	"extensionHandlers.toolCallTimeoutMs": {
		label: "工具调用处理器超时（毫秒）",
		description: "扩展 tool_call 处理器的正有限活动工作超时；无效值使用 30000ms，等待 REVERSE 自有对话框的时间不计入",
	},
	"browser.enabled": {
		label: "浏览器",
		description: "启用 browser eval 前奏以进行脚本化 Chromium 自动化（Puppeteer）",
	},
	"browser.cdpUrl": {
		label: "浏览器 CDP URL",
		description:
			"默认 HTTP CDP 发现端点（例如 http://127.0.0.1:9222），用于附加而非启动浏览器。工具调用中显式的 app.cdp_url 或 app.path 优先。",
	},
	"browser.relay": {
		label: "浏览器中继",
		description:
			"通过 reverse 浏览器中继驱动你自己的 Chrome 标签页。安装一次扩展（`reverse browser-relay install`）；浏览器前奏需要时中继服务器会自动启动。优先于浏览器 CDP URL；设置 REVERSE_BROWSER_RELAY=0 或 REVERSE_BROWSER_RELAY=1 可覆盖。",
	},
	"browser.relayUrl": {
		label: "浏览器中继 URL",
		description: "reverse 浏览器中继端点（默认 http://127.0.0.1:9234）。",
	},
	"browser.headless": {
		label: "无头浏览器",
		description: "以无头模式启动浏览器（禁用则显示浏览器 UI）",
	},
	"browser.cmux": {
		label: "cmux 浏览器",
		description:
			"cmux socket 可用时，使用 cmux WKWebView 表面进行浏览器自动化。设置 PI_BROWSER_CMUX=0 或 PI_BROWSER_CMUX=1 可覆盖。",
	},
	"browser.tern": {
		label: "Tern 浏览器",
		description:
			"在 Tern 窗格内，将浏览器标签页作为画中画打开在 reverse 窗格上（原生 Web 视图），而不是无头 Chromium；没有可承载的 Tern 窗口时回退到 Chromium。显式 app 选项、中继和浏览器 CDP URL 优先；app.tern:false 可使单次打开退出。设置 PI_BROWSER_TERN=0 或 PI_BROWSER_TERN=1 可覆盖。",
	},
	"browser.freezeOnTurnEnd": {
		label: "轮次结束时冻结浏览器标签页",
		description:
			"轮次稳定时冻结 REVERSE 拥有的无头浏览器标签页，使动画页面在空闲时停止消耗 CPU/GPU。标签页下次使用时自动解冻；打开时传 persist:true 可使标签页退出此行为。",
	},
	"browser.idleCloseSec": {
		label: "浏览器空闲关闭超时",
		description:
			"关闭空闲超过这么多秒的 REVERSE 拥有的无头浏览器标签页和 Tern 浏览器画中画（0 = 从不；会话释放仍会回收）。绝不影响中继/CDP/派生的浏览器或其他会话的标签页。",
		options: {
			"0": { label: "从不" },
			"900": { label: "15 分钟" },
			"1800": { label: "30 分钟" },
			"3600": { label: "1 小时" },
		},
	},
	"browser.screenshotDir": {
		label: "截图目录",
		description:
			"保存截图的目录。未设置时截图保存到临时文件。支持 ~。示例：~/Downloads、~/Desktop、/sdcard/Download（Android）",
	},
	"mcp.enableProjectConfig": {
		label: "MCP 项目配置",
		description: "从项目根目录加载 .mcp.json/mcp.json",
	},
	"mcp.startupTimeoutMs": {
		label: "MCP 启动窗口",
		description: "等待初始 MCP 工具发现的毫秒数；0 表示等待连接稳定",
	},
	"mcp.renderMarkdownResults": {
		label: "MCP Markdown 结果",
		description: "在记录中将非 JSON 的 MCP 文本结果渲染为 Markdown",
	},
	"mcp.notifications": {
		label: "MCP 更新注入",
		description: "将 MCP 资源更新注入代理对话",
	},
	"mcp.notificationDebounceMs": {
		label: "MCP 通知防抖",
		description: "将 MCP 资源更新注入对话前的防抖窗口（毫秒）",
	},
	"out.enabled": {
		label: "任务中途回复",
		description:
			"允许主代理写入 out:// 显示 Markdown 回复并继续执行；默认仅在交互界面启用，显式设置适用于其他会话模式。子代理不提供此能力。",
	},
	"extensionHandlers.modeControl": {
		label: "扩展模式控制",
		description: "允许扩展通过 ctx.sessionModes.set() 进入和退出 plan、vibe、goal 和 loop 模式；读取模式状态始终可用",
	},
	"extensionRenderers.assistantText": {
		label: "扩展回复渲染器",
		description:
			"允许扩展更改助手回复的绘制方式、就地重绘回复并接收其自有链接的点击；会话、导出和模型上下文仍保留原始回复文本",
	},
	"act.enabled": {
		label: "Act（评判选点动作）",
		description:
			"在浏览器操作中启用 tab.act/tab.expect，在桌面控制中启用 win.act/win.expect：由 judge 模型角色根据意图选择目标元素或核查屏幕。Auto 在首个可用 judge 为原生模型时启用",
		options: {
			auto: { label: "自动", description: "当首个可用评判模型为原生模型时启用" },
			on: { label: "开启", description: "始终启用，无论 judge 角色解析到哪个模型" },
			off: { label: "关闭", description: "禁用 act 辅助动作" },
		},
	},
	"binja.installDir": {
		label: "Binary Ninja 安装目录",
		description:
			"包含 Binary Ninja 核心库或 macOS .app 包的目录；留空依次查找 $BN_INSTALL_DIR、Binary Ninja 用户目录 lastrun 文件及默认安装位置",
	},
	"binja.python": {
		label: "Binary Ninja Python",
		description: "可加载安装目录下 Binary Ninja Python API 的 Python 3 解释器；留空自动检测",
	},
	"browser.webkit": {
		label: "WebKit 浏览器",
		description:
			"在安装内置无头 WebKit 引擎时优先使用它打开标签页，而非托管 Chromium（未安装浏览器时自动下载到 ~/.o2/lib/abkit）。显式指定 app、relay、Browser CDP URL、Tern 和 cmux 仍优先。可用 PI_BROWSER_WEBKIT=0/1 覆盖。",
	},
	"browser.webkitPath": {
		label: "WebKit 引擎路径",
		description:
			"WebKit 引擎宿主可执行文件或 ABKit 引擎目录（内含 ABHost / Windows 下 ABHost.exe）。未设置时使用已安装的 ~/.o2/lib/abkit/ABHost。支持 ~ 与 PI_BROWSER_WEBKIT_PATH 覆盖。",
	},
	"commit.enabled": {
		label: "选择性提交 (Selective Commit)",
		description: "启用 commit eval 预置工具与 /commit：仅提交当前代理及其子代理编写的代码行",
	},
	"computer.takeover": {
		label: "桌面控制接管策略",
		description: "窗口输入何时接管真实鼠标与键盘（按 Escape 可中止），而非在后台运行",
		options: {
			fallback: {
				label: "回退接管",
				description: "优先后台；后台路由不可用时短暂将目标窗口前置，随后恢复原应用焦点。代理也可单次请求接管",
			},
			foreground: {
				label: "前台接管",
				description: "仅由用户策略决定：对已在前台的窗口及后台不可用的调用接管输入；其余保持后台",
			},
			always: { label: "总是接管", description: "每次窗口与元素输入均接管前台并在调用后恢复焦点" },
			refuse: {
				label: "拒绝接管",
				description: "永不接管：后台不可用时直接失败，同时拒绝代理自发的接管、置顶和菜单操作",
			},
		},
	},
	"dev.autoqa": {
		label: "自动 QA 上报",
		description: "自动工具问题上报（`report_issue`）。默认开启；首次上报会请求同意，拒绝后将禁用直至显式重新开启",
	},
	"dev.autoqaPush.endpoint": {
		label: "自动 QA 推送端点",
		description: "接收自动 QA JSON 报告的完整 URL",
	},
	"disassembler.backend": {
		label: "反汇编后端",
		description:
			"read 选择器与 eval 中 dsm 命名空间使用的分析后端；裸读可执行文件仅显示元数据。Auto 在已安装 IDA Pro 时优先使用 IDA，否则使用 Ghidra（首次分析时自动下载）；Binary Ninja 仅在显式选择时使用",
		options: {
			auto: {
				label: "自动",
				description: "检测到含 idalib 的 IDA Pro 时优先使用，否则使用 Ghidra；从不自动选用 Binary Ninja",
			},
			ghidra: {
				label: "Ghidra",
				description: "通过 PyGhidra 运行；未安装时首次分析自动准备 Ghidra 12.2、JDK 25 与 PyGhidra",
			},
			ida: { label: "IDA Pro", description: "通过 idalib 运行；未找到安装时禁用分析" },
			binja: {
				label: "Binary Ninja",
				description: "通过其无头 Python API 运行（需支持无头模式的许可证）；Auto 从不选用；未找到安装时禁用",
			},
			none: { label: "无", description: "仅展示可执行文件元数据；禁用反汇编分析" },
		},
	},
	"disassembler.idleCloseSec": {
		label: "反汇编数据库空闲关闭超时",
		description:
			"保存并关闭空闲超过此秒数的无引用数据库（0 = 永不）；仍持有的 dsm 句柄保持打开。重新打开时会重置 exec 命名空间",
		options: {
			"0": { label: "永不" },
			"300": { label: "5 分钟" },
			"900": { label: "15 分钟" },
			"1800": { label: "30 分钟" },
			"3600": { label: "1 小时" },
		},
	},
	"disassembler.maxOpen": {
		label: "最大同时打开数据库数",
		description:
			"每个项目同时打开的最大数据库数（每个实例对应一个带后端和二进制标识的 disasm 单元）；超出时会逐出最久未引用的空闲库。用完请关闭持有的 dsm 句柄",
		options: {
			"2": { label: "2" },
			"4": { label: "4" },
			"8": { label: "8" },
			"16": { label: "16" },
		},
	},
	"extensionRenderers.transcriptPresenters": {
		label: "扩展记录呈现器",
		description: "允许扩展以完整形态、紧凑单行或隐藏方式绘制工具调用等记录块；会话、导出与模型上下文保持不变",
	},
	"find.timeoutMs": {
		label: "Find 超时时间",
		description:
			"单次 find 工具调用的墙钟时间预算（毫秒，1000 到 600000）。评判模型较慢时可调高；超时后返回目前已验证的命中",
		options: {
			"20000": { label: "20 秒" },
			"60000": { label: "1 分钟" },
			"120000": { label: "2 分钟" },
			"300000": { label: "5 分钟" },
			"600000": { label: "10 分钟" },
		},
	},
	"find.verifyModel": {
		label: "Find 校验模型",
		description:
			"find 段落校验优先尝试的模型选择器（例如 openrouter/liquid/d1-ultra），优先于 judge 角色；文件名与草图排序仍使用 judge 角色。未设置时由 judge 角色校验",
	},
	"ghidra.installDir": {
		label: "Ghidra 安装目录",
		description:
			"Ghidra 12+ 安装目录（含 Ghidra/application.properties）；留空依次查找 $GHIDRA_INSTALL_DIR、Homebrew，或使用托管下载目录",
	},
	"ghidra.python": {
		label: "Ghidra Python",
		description: "可导入 pyghidra 的 Python 解释器；留空则使用基于安装包内置 wheel 构建的托管虚拟环境",
	},
	"gitlab.enabled": {
		label: "GitLab CLI 工具",
		description:
			"启用 gitlab 工具（基于 op 派发项目、文件、Issue、合并请求、讨论、搜索、检出、推送和 CI 流水线工作流）",
	},
	"images.questionRouting": {
		label: "图片提问路由",
		description: "在模型看到图片前，允许图片工具按问题导向路由和处理图像",
	},
	"mcp.builtinTransforms": {
		label: "MCP 内置转换",
		description:
			"跳过已有 reverse 自带工具替代的已识别 MCP 服务（例如 eval 已运行 JavaScript 时跳过 Codex 的 node_repl）",
	},
	"mcp.evalNamespaces": {
		label: "MCP Eval 命名空间",
		description: "将每个 MCP 服务暴露为 eval 全局命名空间（如 github.create_issue(...)），而非顶层工具或工具命令",
	},
	"mcp.idleStopMinutes": {
		label: "MCP 空闲停止时间",
		description: "共享 MCP 服务在连续多少分钟未使用后停止；下次请求时会自动重启",
	},
	"mcp.shared": {
		label: "共享 MCP 服务",
		description:
			"通过守护进程运行 MCP 服务，使每个 reverse 实例共享同一服务进程与工具目录缓存。保持会话状态的服务仍保留每实例独立进程（不可用时回退为私有服务）",
	},
	"spotlight.experiment.enabled": {
		label: "Spotlight 实验",
		description: "使用 Stencil Spotlight 整形工具输出并排序 find 结果，同时记录每次整形结果到会话中",
	},
	"todo.backend": {
		label: "Todo 后端",
		description: "待办列表镜像同步的目标扩展；Native 表示仅保存在当前会话中",
	},
	"todo.midRunNudges": {
		label: "运行中 Todo 提醒",
		description: "长轮次持续修改内容时提醒更新待办列表的频率",
		options: {
			off: { label: "关闭", description: "运行中从不提醒" },
			capped: { label: "上限控制", description: "在 12 次编辑或命令后提醒，在列表变更或用户发消息前最多提醒两次" },
			backoff: { label: "指数退避", description: "按翻倍间隔持续提醒：12、24、48、96，此后每 192 次编辑或命令一次" },
		},
	},
	"tools.commandDocs": {
		label: "工具命令提示词文档",
		description:
			"选择哪些挂载命令将其 `--help` 文本内联到系统提示词中。仅内置项会内联核心工具而让 MCP 和扩展工具保持按需查阅。",
		options: {
			inline: { label: "全部命令", description: "为每个挂载命令内联帮助文档。" },
			builtins: { label: "仅内置", description: "内联内置命令帮助；MCP 与扩展命令按需查阅。" },
			catalog: { label: "仅目录", description: "仅列出所有命令；按需运行 `--help`。" },
		},
	},
	"tools.commandInline": {
		label: "工具命令内联帮助模式",
		description:
			"当“工具命令提示词文档”为“仅内置”时，同时内联名称匹配这些 glob 模式的动态命令（例如 mcp__context_mode_*）。“仅目录”忽略此项。",
	},
	"tools.commandNotices": {
		label: "工具命令挂载通知",
		description: "当 MCP 或扩展工具以命令形式挂载或卸载时显示通知；模型仍会在下一次提示时获知变更。",
	},
	"tools.commands": {
		label: "工具命令化 (Tool Commands)",
		description:
			"将不常用（可发现）的工具挂载为带 `--help` 的 bash 命令，而非每次请求都发送其完整 schema。需要启用 bash 工具；未启用 bash 的会话仍将所有已启用工具保留在顶层。关闭则直接暴露全部已启用工具。",
	},
	"wait.idleTimeout": {
		label: "Wait 空闲超时",
		description:
			"`wait` 在代理自身后台任务或服务无新动态时阻塞并返回运行中快照的时间。阶梯：首次 5s，连续等待 4m；固定时长：每次相同窗口；无：仅在任务完成、收到消息、引导或中断时结束。等待回复始终使用阶梯模式",
		options: {
			ladder: { label: "阶梯（默认）", description: "默认；先 5s，连续等待 4m" },
			"1m": { label: "1 分钟" },
			"5m": { label: "5 分钟" },
			"15m": { label: "15 分钟" },
			"30m": { label: "30 分钟" },
			"1h": { label: "1 小时" },
			none: { label: "无", description: "阻塞直到任务/服务完成或新消息到达" },
		},
	},
};

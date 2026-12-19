// AI生成
window.__ModuleLoader__.load({
	id: "dsh-auto-approval-frame",
	factory: (require) => {
		const module = { exports: {} };
		const exports = module.exports;
		const react = require("react");
		const primitives = require("@deepseek-ai/dsh-client-ui-primitives/client");
		const { Button, Input, Switch, SegmentedControl } = primitives;

		const name = "dsh-auto-approval-frame";
		const inject = ["slots", "locale", "configForms"];
		const PACKAGE_NAME = "dsh-auto-approval-frame";
		const PLUGIN_NAME = "dsh-auto-approval-frame";
		const ROW_ID = "auto-approval-frame";
		const ROW_CONFIG_KEY = `${PACKAGE_NAME}#${ROW_ID}`;
		const LOCALE_NS = "dsh-auto-approval-frame";
		const AUDIT_ROUTE = "/api/auto-approval-frame/audit";
		// 只回计数（共 N 条／本会话 N 条／几段）：刷新第二段用，不读条目、不分组。
		const AUDIT_COUNTS_ROUTE = "/api/auto-approval-frame/audit/counts";
		const AUDIT_EXPORT_ROUTE = "/api/auto-approval-frame/audit/export";
		const AUDIT_CLEAR_ROUTE = "/api/auto-approval-frame/audit/clear";
		const FRAME_ROUTE = "/api/auto-approval-frame/frame";
		const MODELS_ROUTE = "/api/auto-approval-frame/models";
		const SECRETS_ROUTE = "/api/auto-approval-frame/secrets";
		const EXPLAIN_ROUTE = "/api/auto-approval-frame/explain";
		const EXPLAIN_COMMAND_ROUTE = "/api/auto-approval-frame/explain-command";
		// apply() 时留住宿主上下文：会话「审计」标签里的「设置」按钮要用它的导航服务。
		// 插槽组件本身拿不到 ctx，宿主也不把 ctx 透传给 conversation.view 的贡献。
		let hostCtx = null;
		// 卡头只有一行且不认换行，出处／目标／评审原话／评审看到从这里按 callId 取。
		const CARD_DETAIL_ROUTE = "/api/auto-approval-frame/card-detail";
		// 审计卡上就地加一条工具规则（只写用户行）。
		const TOOL_RULE_ROUTE = "/api/auto-approval-frame/tool-rule";
		// 脚本行：审计卡上「放行这个脚本」写一行命令规则（可带批过的内容）；命令安全表里
		// 同一格改成「命令匹配」时走同一条通道把内容绑定去掉。
		const SCRIPT_RULE_ROUTE = "/api/auto-approval-frame/script-rule";
		const RULES_CODEC_ROUTE = "/api/auto-approval-frame/rules/codec";
		// 敏感规则的条件值落盘是密文（`enc:v1:`）：页面显示明文，保存前再封回去。
		const SEALED_PREFIX = "enc:v1:";
		const isSealedValue = value => typeof value === "string" && value.startsWith(SEALED_PREFIX);
		const hasSealedRows = rows => Array.isArray(rows) && rows.some(row => isSealedValue(row?.match));
		async function codecSensitiveRows(op, rows) {
			const response = await fetch(RULES_CODEC_ROUTE, {
				method: "POST",
				credentials: "same-origin",
				cache: "no-store",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ op, plane: "sensitive", rows }),
			});
			const body = await response.json().catch(() => ({}));
			if (!response.ok || body.ok !== true)
				throw new Error(body.error || `HTTP ${response.status}`);
			// 宿主回什么都不能把「不是行数组」写进配置：这不是类型洁癖，是防一次静默清空。
			if (!Array.isArray(body.rows))
				throw new Error('规则封装接口没有返回行数组');
			return body.rows;
		}

		const ICON_ATTRIBUTE = "data-frame-icon";
		const ICON_HEALTH_EVENT = "dsa-frame:icon-health";
		const LABEL_ATTRIBUTE = "data-frame-label";
		const ORIGINAL_LABEL_ATTRIBUTE = "data-frame-original-label";
		const ORIGINAL_ARIA_ATTRIBUTE = "data-frame-original-aria";
		const PERMISSION_LABEL_SETS = {
			readOnly: ["Read Only", "仅可查看"],
			workspaceWrite: ["Workspace Write", "工作区内修改"],
			auto: ["Auto approval", "自动审批"],
			fullAccess: ["Full access", "完全权限"],
		};
		const SHIELD_PATH = "M6.59624 2.14853C7.50155 1.80917 8.49914 1.80919 9.40444 2.14859L13.9245 3.84317V7.11961C13.9245 11.6089 10.5565 13.5975 8.00035 14.5779C5.44423 13.5975 2.07544 11.6089 2.07544 7.11961V3.84317L6.59624 2.14853Z";
		const BOLT_PATH = "M8.692 5.152 6.074 8.231 8.019 8.231 7.289 11.039 9.926 7.724 8.103 7.724Z";
		const CONFIGURED_AUTO_NAME = "Auto approval";
		const languageOf = (doc) => String(doc?.documentElement?.lang || doc?.defaultView?.navigator?.language || "");
		const autoName = (doc) => (/^zh(?:-|$)/i.test(languageOf(doc)) ? "自动审批" : CONFIGURED_AUTO_NAME);
		// ── page copy: Chinese source, English overlay ───────────────────────
		// The settings page is built from plain React elements. `h` is the one
		// place that turns the tree into elements, so UI strings are translated
		// here (children and the handful of display props) instead of at 200+
		// call sites. Unknown strings — paths, commands, audit messages — pass
		// through unchanged; the dictionary only matches known UI copy.
		const hostCreateElement = react["createElement"];
		const uiEnglish = () => /^en(?:-|$)/i.test(languageOf(globalThis.document));
		const UI_EN = {};
		const UI_DYNAMIC = [];
		const uiText = (text) => {
			if (!uiEnglish() || typeof text !== "string" || text === "") return text;
			const exact = UI_EN[text];
			if (exact !== undefined) return exact;
			const fragments = text
				.replace(/命中规则 /g, "Rule hit ")
				.replace(/规则结果 /g, "Result ")
				.replace(/(^|· )工具 /g, "$1Tool ")
				.replace(/(^|· )权限 /g, "$1Grant ")
				.replace(/(^|· )耗时 /g, "$1Duration ")
				.replace(/(^|· )规则 /g, "$1Rule ")
				.replaceAll("宿主未提供该接口", "the host did not provide the endpoint");
			for (const [pattern, replace] of UI_DYNAMIC) {
				const match = pattern.exec(fragments);
				if (match !== null) return replace(match);
			}
			return fragments;
		};
		const uiChild = (child) => Array.isArray(child)
			? child.map(uiChild)
			: (typeof child === "string" ? uiText(child) : child);
		const uiProps = (props) => {
			if (props === null || typeof props !== "object") return props;
			let out;
			const put = (key, value) => {
				if (value === props[key]) return;
				out ??= { ...props };
				out[key] = value;
			};
			for (const key of ["label", "hint", "title", "desc", "placeholder", "aria-label", "ariaLabel"]) {
				if (typeof props[key] === "string") put(key, uiText(props[key]));
			}
			if (Array.isArray(props.options)) {
				put("options", props.options.map((option) => {
					if (typeof option === "string") return uiText(option);
					if (option !== null && typeof option === "object" && typeof option.label === "string")
						return { ...option, label: uiText(option.label) };
					return option;
				}));
			}
			if (typeof props.children === "string") put("children", uiText(props.children));
			else if (Array.isArray(props.children)) put("children", props.children.map(uiChild));
			return out ?? props;
		};
		const h = (type, props, ...children) => hostCreateElement(type, uiProps(props), ...children.map(uiChild));

		Object.assign(UI_EN, {
			"允许": "Release",
			"人工": "Human",
			"拒绝": "Deny",
			"直接放行：不调模型、不弹面板，这一步就此定掉（结果该遮还是遮）": "Release now: no model call, no prompt; this step is final (results are still masked).",
			"直接弹给你确认，AI 不再判": "Ask you directly; AI does not decide.",
			"直接拒绝，工具收到拒绝原因": "Deny directly; the tool receives the reason.",
			"读取": "Read",
			"写入": "Write",
			"删除": "Delete",
			"命令": "command",
			"路径": "path",
			"域名或 IP": "host or IP",
			"工具": "tool",
			"内容": "content",
			"命令安全": "Command safety",
			"一条命令一行：命令名＋四档＋开关。表内自上而下，先命中那条说话。": "One command per row: command name, tier, on/off. Rows are checked top down; the first row that speaks wins.",
			"这一张表只看程序名，不看这次动的是哪个文件；动的是哪儿由文件表判，两张表取最严。": "This table looks only at the program name, not at which file the call touches; where it lands is decided by the file table, and the stricter of the two applies.",
			"文件安全": "File safety",
			"表内自上而下，先命中那条说话；每条路径按读／写／删三格各点一档。": "Rows are checked top down; the first row that speaks wins. Each path sets its own read, write and delete tier.",
			"~ ＝家目录；单个 * 只匹配一级，连续两个 * 匹配任意层级；以 / 或 \\ 结尾＝该目录及其全部内容。路径行只接受这几种写法，不能写正则。": "~ is the home directory; a single * matches one level, a double * matches any depth; a trailing / or \\ means that directory and everything under it. Path rows accept only these patterns — no regular expressions.",
			"网络安全": "Network safety",
			"按优先级控制 URL 和域名访问。": "Control URL/host access by priority.",
			"按主机名或 IP 匹配：api.example.com、*.example.com、*；不支持端口、路径和局部通配。": "Matches hostname or IP: `api.example.com`, `*.example.com`, `*`; ports, paths and partial wildcards are not supported.",
			"一行一个目的地归属，行内四格按动作各点一档；表内自上而下，命中即停，空格子继续往下走。": "One destination per row, with a tier for each of the four actions. Rows are checked top down; the first matching cell wins, and an empty cell passes to the next row.",
			"用户写的 IP／域名行排在类别行前面；本机／内网／公网／判不出四行平行排在后面，判不出那行固定末位、兼兜底，没有第五行。域名和 IP 按判定出的归属落同一行。方向判不出不占格，按这一行的整行档处理。具名行按主机名或 IP 匹配：api.example.com、*.example.com；不支持端口、路径和局部通配。": "Your named IP/host rows come first, then four parallel destination rows: local, private, public and unknown. The unknown row is fixed last and doubles as the fallback; there is no fifth row. Domains and IPs land in the same row by resolved ownership. An undetermined direction takes no cell and uses the row tier instead. Named rows match a hostname or IP such as `api.example.com` or `*.example.com`; ports, paths and partial wildcards are not supported.",
			"下载": "Download", "远端只读": "Remote read", "上行": "Upload", "远端执行": "Remote exec", 
			"工具规则": "Tool rules",
			"按工具名控制，例如整个 MCP 工具族。": "Control by tool name, e.g. the whole MCP family.",
			"按工具名匹配：bash、write、mcp:*（整个 MCP 族）。": "Matches tool names: `bash`, `write`, `mcp:*` (the whole MCP family).",
			"检测规则": "Detection rules",
			"认出内容里的凭据形状，命中就先遮成占位符，再按档位处置。": "Recognize credential shapes; mask a hit into a placeholder first, then apply the action.",
			"预设 9 条形状（私钥／JWT／AWS key／Bearer／服务密钥／凭据赋值／连接串／邮箱／身份证号）就在这张表里，改正则、换动作、停用都在行上动。脱敏顶掉的是这一行匹配到的整段，要只遮值就把正则写成只匹配值；带 * 的通配行定位不到具体一段，只能拒绝或允许。": "The nine built-in shapes (private key / JWT / AWS key / Bearer / service key / credential assignment / connection string / email / ID number) are rows in this table; edit the regex, action or disable them in the row. Redaction removes the matched span; to mask only the value, write a value-only regex. Wildcard rows cannot locate a span, so they can only deny or allow.",
			"预设行": "Preset rows",
			"你的规则": "Your rules",
			"事实闸": "Fact gate",
			"内置规则": "Built-in rules",
			"自定义": "Custom",
			"自定义规则": "Custom rules",
			"框架校验": "Framework check",
			"客户端返回": "Client response",
			"审计维护": "Audit maintenance",
			"人工审批": "Human approval",
			"敏感信息表": "Sensitive info table",
			"判定阶段": "Decision stage",
			"规则来源": "Rule source",
			"命中规则": "Rule hit",
			"规则结果": "Result",
			"耗时": "Duration",
			"处置": "Outcome",
			"事件类型": "Event type",
			"外项目闸": "Foreign project gate",
			"AI 快判": "AI fast review",
			"AI 深评": "AI deep review",
			"结果脱敏": "Result redaction",
			"生命周期": "Lifecycle",
			"配置变更": "Config change",
			"未判定": "Not decided",
			"是否接管": "Managed?",
			"会话权限档": "Session permission tier",
			"安全规则": "Safety rules",
			"预设行＋你的有序表": "Preset rows + your ordered table",
			"内置规则＋自定义规则（含只读举证行）": "Built-in rules + custom rules (incl. read-only evidence rows)",
			"只读·会话内部工具": "Read-only / session-internal tools",
			"小模型": "Small model",
			"跟随会话／指定预设": "Session / selected preset",
			"宿主审批面板": "Host approval panel",
			"检测规则命中→先遮，再按档位问／放／拦": "Detection hit → mask first, then ask/release/deny",
			"评审模型": "Review model",
			"接管与模式": "Takeover & mode",
			"本插件只在客户端「权限」档为「自动审批」的会话里接管。新会话默认用哪个档在客户端设置的「权限」里选，改完只对之后新建的会话生效；当前会话用 /permission 切换。这一档下 AI 先审再放行：模型没有结论、或必须强制人工，仍然回到你手上确认。": "This plugin only takes over sessions whose client \"Permission\" tier is \"Auto approval\". The default tier for new sessions is chosen in the client's \"Permission\" setting and applies only to sessions created afterwards; the current session is switched with /permission. In that tier AI reviews before release: if the model has no conclusion, or a human is required, it still comes back to you.",
			"启用本插件": "Enable this plugin",
			"关掉后本插件不拦不判、也不记账；当前会话若在「自动审批」档，命令会直接执行——该档沙箱已是全盘，宿主不再弹审批": "When off, this plugin does not block, judge, or log. If the current session is on the \"Auto approval\" tier, commands run directly: that tier already grants full disk access, so the host no longer prompts.",
			"审批级别": "Approval level",
			"全放通＝命令不经拦截直接执行，只在台账记一条；规则＝规则表自行放行或拒绝，须人工的直接交你判决，可交 AI 的也由你判决，AI 只给出意见；规则＋AI＝规则表自行放行或拒绝，须人工的直接交你判决，可交 AI 的由 AI 判决，AI 也无结论时由你判决": "Full pass-through = commands run without interception and the plugin only logs a line; Rules = the rule table releases or rejects on its own, items marked for human review go straight to you, and anything open to AI is likewise decided by you while AI only gives advice; Rules + AI = the rule table releases or rejects on its own, items marked for human review go straight to you, anything open to AI is decided by AI, and whatever AI also cannot conclude is decided by you.",
			"全放通": "Full pass-through",
			"规则": "Rules",
			"规则＋AI": "Rules + AI",
			"表内自上而下，先命中那条说话；表间取最严：拒绝＞人工＞交 AI＞允许。一张表全没命中＝没人放行，交模型判。": "Within a table, rows are checked top down and the first row that speaks wins. Across tables the strictest tier applies: deny > human > AI > allow. If no row speaks, nobody released it — the model decides.",
			"规则没定论时由模型判断：证据（事实、目标、git 状态、你说过的授权）交给它，它只能说放行、否决或升级。开启后每次审查有少量 token 消耗。": "When rules do not decide, the model judges: facts, targets, git state and your authorization go to it; it can only allow, block or escalate. Each review costs a small number of tokens.",
			"谁来做评审": "Who reviews",
			"跟随会话＝用当前对话同一个模型；指定预设＝从下面挑一个已配好的模型": "Session = use the same model as this conversation; preset = pick a configured model below.",
			"跟随会话": "Follow session",
			"指定预设": "Selected preset",
			"手填：宿主注册名，如 deepseek": "Manual: host provider id, e.g. deepseek",
			"手填：模型 id，如 deepseek-chat": "Manual: model id, e.g. deepseek-chat",
			"AI 解读跳过思考": "Skip thinking for AI explanations",
			"审批卡上的「AI 解读」禁用思考。": "Turns off thinking for the AI explanation on the approval card.",
			"判定存根": "Decision trace",
			"把转人工／被拒那次判定的现场留在本机：分段、目标判定、命中的行、送审的卡和原话，以及送审证据原文（已脱敏，可能含脚本正文）。默认开启，只留三天，不进正式台账。": "Keeps the scene of each ask/deny decision on this machine: segments, per-target verdicts, hit rows, the card and your words sent for review, plus the evidence text as sent (already redacted; may contain script bodies). On by default, kept for three days, never written into the formal ledger.",
			"启用 AI 快判": "Enable AI fast review",
			"只有一条命令、而且只写不删时，先问一次小模型；它只能说放行或升级，升级后走深评": "Ask a small model once when the command has a single target and is a write, not a delete; it can only allow or escalate; escalation goes to deep review.",
			"自定义审查规则": "Custom review rules",
			"每行一条，追加给模型的提示词末尾；只能加限制，不能放宽。例：禁止删除 .git 目录": "One per line, appended to the reviewer prompt; they can only narrow, never widen. Example: never delete .git.",
			"深评输出上限（token）": "Deep review output limit (tokens)",
			"要装下判定结论和理由；512 容易截断，2048 起；调大只多花输出费": "Must fit the verdict and its reasoning; 512 often truncates; 2048 or more is recommended. Larger only costs more output.",
			"深评超时（毫秒）": "Deep review timeout (ms)",
			"超过就算评审失败，转人工确认；20000＝20 秒": "Exceeding this counts as a failed review and falls back to a human; 20000 = 20 s.",
			"证据预算（字符）": "Evidence budget (chars)",
			"送给深评的上下文上限，最多 48000 字符；越大越准但越贵": "Context cap sent to deep review, max 48,000 chars; larger is more accurate but costs more.",
			"快判输出上限（token）": "Fast review output limit (tokens)",
			"快判只回一个 JSON，256 够用": "Fast review returns one JSON object; 256 is enough.",
			"快判超时（毫秒）": "Fast review timeout (ms)",
			"超时即升级到深评，不拦人": "Timeout escalates to deep review; it does not block.",
			"AI 解读输出上限（token）": "AI explanation output limit (tokens)",
			"一次解读token上限大小；调大只多花输出费": "The token cap for one explanation. Larger only costs more output.",
			"敏感保护": "Sensitive protection",
			"这一卡两件事，平行看：「检测规则」认出内容里的凭据形状，「敏感信息」记着遮出来的占位符。命中就先遮，再按你选的处置方式办——默认问你拒绝还是允许。": "Two halves, side by side: 'Detection rules' recognize credential shapes; 'Sensitive data' keeps the placeholders that masking produced. A hit is masked first, then the action you picked applies — by default it asks you to deny or allow.",
			"启用检测与处置": "Enable detection & handling",
			"关掉＝整张检测规则表不再表态，工具返回原样进模型上下文": "When off, the whole detection table says nothing and tool results go to the model unchanged.",
			"写完之后自动把占位符换成真值": "Restore placeholders after a file write",
			"自动回写": "Auto-restore",
			"邮箱": "Email",
			"手机号": "Phone number",
			"身份证号": "National ID",
			"连接串": "Connection string",
			"凭据赋值": "Credential assignment",
			"设备密码": "Device password",
			"服务密钥": "Service key",
			"私钥": "Private key",
			"Bearer 令牌": "Bearer token",
			"高熵令牌": "High-entropy token",
			"写之前问要不要还原占位符": "Ask before write-back, per file",
			"允许还原": "Allow restore",
			"默认关闭：关着＝模型调 aaf_secret 才换（文件和命令都走它）；打开＝写完普通文件自动换、不问就落盘，命令里仍要调 aaf_secret": "Off by default. Off: the model calls aaf_secret to swap a placeholder in a file or in a command. On: after a regular file write the plugin swaps placeholders and saves the plaintext without asking; placeholders inside a command still need aaf_secret.",
			"审计中心": "Audit center",
			"每次调用、每条规则命中、每个人工答复和工具最终结果都进哈希链台账（按天分段）；「判定阶段」和「规则来源」说明它在判定链上的哪一步。": "Every call, rule hit, human answer and final tool result goes into the hash-chained ledger (day segments); the decision stage and rule source show its step on the ladder.",
			"保留天数": "Retention days",
			"超过天数的旧记录会被裁掉，只留一条「已裁掉」的记号": "Records older than this are pruned, leaving only a “pruned” marker.",
			"总大小上限（字节）": "Total size limit (bytes)",
			"超限从最旧的段开始裁；默认 512MB": "Over the limit, the oldest segments are pruned first; default 512 MB.",
			"单段上限（字节）": "Segment size limit (bytes)",
			"当天段写到这个大小就换下一个序号；默认 50MB": "When today's segment reaches this size, the next sequence number starts; default 50 MB.",
			"全部时间": "All time",
			"今天": "Today",
			"近 7 天": "Last 7 days",
			"近 30 天": "Last 30 days",
			"全部处置": "All outcomes",
			"全部阶段": "All stages",
			"全部事件类型": "All event types",
			"已放行": "Allowed",
			"转人工": "Asked",
			"已拦截": "Blocked",
			"已批准": "Approved",
			"已拒绝": "Rejected",
			"失败": "Failed",
			"未接管": "Delegated",
			"信息": "Info",
			"命令结果": "Result",
			"收起命令结果": "Hide result",
			"交 AI": "AI decides",
			"添加规则": "Add rule",
			"保存修改": "Save changes",
			"写入中…": "Saving…",
			"插件工具不限于搜索——它也可能写盘、读文件、把内容发出去；放行之后这些都不再单独问你。": "A plugin tool is not limited to searching — it may also write files, read files and send content out; once released, none of that asks you again.",
			// 末句是独立节点（要加粗），所以单独一条：末尾留空格，拼起来才不断字。
			"请认真识别。": " Look closely before you decide.",
			// 会话头「审计」标签
			"会话标签": "Session tab",
			"在会话头部加一个「审计」标签，只列这个会话的判定记录；关掉只影响这个入口，台账照旧写": "Adds an \"Audit\" tab to the session header that lists only this session's decisions; turning it off hides the entry, the ledger is still written.",
			"这个会话还没有判定记录。": "No decisions recorded in this session yet.",
			"没有当前会话，读不到它的审计。": "No current session, so there is no audit to read.",
			"工具调用": "Tool calls",
			"审批": "Approval",
			"审计": "Audit",
		});

		Object.assign(UI_EN, {
			"自动审批框架": "Auto Approval Frame",
			"本页只配 DSH 的「自动审批」这一档。一次调用依次经过下面几步：前一步没给出结论，才轮到下一步。点一格跳到对应卡片。": "This page configures the Auto approval tier only. Each call walks the steps below; the next step runs only when the previous one has no verdict. Click a step to jump to its card.",
			"配置暂不可读（该 profile 未激活本插件）。页面只展示，不接收写入。": "Configuration is not readable right now (this profile has not activated the plugin). The page is read-only.",
			"没有改动": "No changes",
			"撤销": "Undo",
			"恢复默认": "Restore defaults",
			"只清你对预设的改动，你自己写的行不动": "Only clears your changes to preset rows; the rows you wrote yourself stay.",
			"保存中…": "Saving…",
			"保存": "Save",
			"不表态": "No opinion",
			"已停用": "Disabled",
			"启用中": "Enabled",
			"上移（更先命中）": "Move up (matches earlier)",
			"下移": "Move down",
			"删除这一行": "Delete this row",
			"按住拖动排序": "Drag to reorder",
			"预设": "Preset",
			"当": "When",
			"命中": "Hit",
			"匹配": "Matches",
			"这串是说明：命中由事实层判定，能改的是档位和启用开关": "This text is explanatory: the fact layer decides hits; you can change the action and the enable switch.",
			"新增行的默认动作": "Default action for new rows",
			"新规则默认": "New rule default",
			"＋ 添加": "＋ Add",
			"还没有自己的规则": "No custom rules yet",
			"‹ 返回": "‹ Back",
			"这一条现在不算数，点它启用": "This row is inactive; click to enable it",
			"这一条读不出来：改对正则或档位才会生效": "This row can't be parsed: fix the regex or the tier to make it apply.",
			"读不出来": "Unreadable",
			"让这一条先不表态（预设形状不能删，只能关）": "Make this row say nothing (built-in shapes can only be disabled, not deleted)",
			"让这一条不再拉高（预设行不能删，只能关）": "Stop this row from raising the tier (preset rows can only be disabled, not deleted)",
			"判定记录": "Decision log",
			"读取中…": "Loading…",
			"刷新": "Refresh",
			"导出 JSONL": "Export JSONL",
			"导出 Markdown": "Export Markdown",
			"清空中…": "Clearing…",
			"确认清空": "Confirm clear",
			"清空": "Clear",
			"搜索动作 / 工具 / 规则 / id": "Search action / tool / rule / id",
			"复制": "Copy",
			"已复制": "Copied",
			"未放行": "Not auto-released",
			"启动/配置等非判定事件不进列表；选「生命周期」分类时仍可见": "Boot/config events are hidden from this list; choose the Lifecycle category to see them.",
			"隐藏启动记录": "Hide boot records",
			"隐藏配置变更": "Hide config changes",
			"隐藏人工答复": "Hide human answers",
			"正在读取…": "Loading…",
			"没有符合条件的记录。": "No matching entries.",
			"上一页": "Previous",
			"下一页": "Next",
			"0 条": "0 entries",
			"检查宿主的 audit 路由是否已挂载（connection.fetch），或重启 DSH 后再看。": "Check that the host's audit route is mounted (connection.fetch), or restart DSH and try again.",
			"哈希链校验通过": "Hash chain verified",
			"断了": "broken",
			"敏感信息": "Sensitive data",
			"正在读取敏感信息表…": "Loading the secret vault…",
			"还没有占位符——脱敏过一次，或把明文写进上面的框、够 6 个字符后点添加，才会有。": "No placeholders yet — mask something once, or add a string above.",
			"显示这一条完整明文（会记一笔台账）": "Show the full plaintext (this is audited)",
			"收起明文": "Hide plaintext",
			"显示": "Show",
			"收起": "Hide",
			"这条占位符会在写文件后被换回明文，点它关掉": "This placeholder is restored to plaintext after a file write; click to turn it off.",
			"这条不参与自动回写，点它打开": "This placeholder is not auto-restored; click to turn it on.",
			"回写开": "Restore on",
			"回写关": "Restore off",
			"删掉这条映射（占位符从此换不回明文）": "Delete this mapping (the placeholder can no longer be restored).",
			"清空后所有占位符都换不回明文，确定？": "After clearing, no placeholder can be restored. Continue?",
			"取消": "Cancel",
			"清空映射表": "Clear vault",
			"全选": "Select all",
			"取消全选": "Clear selection",
			"取消选择": "Clear selection",
			"搜标签、来源、字数或明文；要登记新明文就写进来，够 6 个字符后点添加": "Search labels, sources, char counts or plaintext — or type new plaintext here and register it once it reaches 6 characters",
			"＋ 添加": "+ Add",
			"分类": "Category",
			"未分类": "Uncategorised",
			"这条明文登记进哪一类": "Which category this plaintext belongs to",
			"＋ 自己写一个…": "+ Write your own…",
			"分类名": "Category name",
			"至少 6 个字符才能登记": "At least 6 characters to register",
			"至少 6 个字符：太短的串会把正常正文也遮掉": "At least 6 characters — shorter strings would mask ordinary text too",
			"没存进去": "Not saved",
			"确认删除": "Confirm delete",
			"勾上之后可以在表底一次删掉这几条；按住 shift 点另一行可整段选": "Tick entries to delete them together from the footer; hold shift to tick a whole range",
			"模拟审批": "Simulate approval",
			"把要核的动作粘进来，宿主按当前配置走一遍判定链，逐步回它会怎么被处置。不调模型、不执行任何东西。": "Paste the action; the host walks the current ladder and shows where it lands. No model call, nothing executed.",
			"粘贴一条命令，或一个路径（按删除试）": "Paste a command, or a path (tested as a deletion)",
			"模拟中…": "Simulating…",
			"模拟一下": "Simulate",
			"结论": "Verdict",
			"（按删除该路径试）": " (tested as a deletion)",
			"判定链": "Ladder",
			"可配": "configurable",
			"固定": "fixed",
			"宿主未提供判定链接口": "The host did not provide the frame endpoint.",
			"宿主未提供模型目录接口": "The host did not provide the model catalog endpoint.",
			"宿主读审计失败": "The host failed to read the audit store.",
			"宿主读敏感表失败": "The host failed to read the secret vault.",
			"清空失败": "Clear failed",
			"审计已清空（保留清空标记）": "Audit cleared (the clear marker is kept).",
			"读不到": "Unavailable",
			"每行一个": "One per line",
			"要写绝对路径或 ~ 开头的路径": "Use an absolute path or a path starting with ~",
			"不能是盘根": "Cannot be a filesystem root",
			"不能是家目录本身": "Cannot be the home directory itself",
			"太宽（至少到家目录下一层）": "Too broad (must be at least one level below the home directory)",
			"不能是工作区根本身": "Cannot be the workspace root itself",
			"落在凭据／客户端目录里": "Falls inside a credential/client directory",
			"像凭据文件": "Looks like a credential file",
			"系统关键目录": "OS-critical directory",
			"不能整棵打开 ~/.dsh，只能开子目录": "Cannot open the whole ~/.dsh tree; open a subtree instead",
			"信任行要写路径，不支持正则": "Trust rows take paths, not regexes",
			"空路径": "Blank path",
			"正在读宿主已配置的模型…": "Loading the host's configured models…",
			"宿主没注册任何可列出的模型，请改用手填的 Provider／Model": "The host has no listable models; fill in Provider/Model manually.",
			"已导出": "Exported",
			"预设行＋你的有序表（含只读举证行）": "Preset rows + your ordered table (incl. read-only evidence rows)",
			"宿主组合点": "Host composition point",
			"AI 快判（未送）": "AI fast pass (not sent)",
			"AI 深评（未送）": "AI deep review (not sent)",
			"这条不参与自动回写，点开关打开": "This row does not take part in write-back; switch it on to include it",
			"这条占位符会在写文件后被换回明文，点开关关掉": "This placeholder is restored to plaintext after a file write; switch it off to stop that",
			"为这一次回写签发授权（会话＋目的＋用途＋期限）": "Issue a grant for this write-back (session + target + purpose + lifetime)",
			"会话 ID（台账里的 sessionId）": "Session ID (the sessionId in the audit log)",
			"目的文件绝对路径": "Absolute path of the target file",
			"有效分钟": "Valid minutes",
			"签发": "Issue",
			"一次性": "One-time",
			"未知原因": "unknown reason",
			"宿主未提供审计接口": "the host did not provide the audit endpoint",
			"兜底行固定最后：不可删、不可上移": "The fallback row stays last: it cannot be deleted or moved up",
			"这次保存没被宿主接受，值仍是上次存下的那份": "The host rejected this save; the previous value stays.",
		});

		UI_DYNAMIC.push(
			[/^证据预算最多 (\d+) 字符，这次没保存；值仍是上次存下的那份$/, m => `Evidence budget is capped at ${m[1]} chars; nothing was saved and the previous value stays`],
			[/^(\d+) 项待保存$/, m => `${m[1]} unsaved change${m[1] === "1" ? "" : "s"}`],
			[/^保存（(\d+)）$/, m => `Save (${m[1]})`],
			[/^已保存 (\d+) 项$/, m => `Saved ${m[1]} item${m[1] === "1" ? "" : "s"}`],
			[/^链上第 (.+) 步$/, m => `Chain step ${m[1]}`],
			[/^第 (\d+) 条：自上而下匹配，命中的第一条生效$/, m => `Row ${m[1]}: top-down; the first match wins`],
			[/^(\d+) 条 · 明文只在本机映射表，查看会记一笔台账$/, m => `${m[1]} entries · plaintext stays in the local vault; viewing one is audited`],
			[/^(.+)····（(\d+) 字）$/, m => `${m[1]}···· (${m[2]} chars)`],
			[/^(\d+) 次 · 出处 (.+)$/, m => `${m[1]} hits · source ${m[2]}`],
			[/^匹配 (\d+) \/ 共 (\d+) 条审批 · (\d+) 段$/, m => `Matched ${m[1]} / ${m[2]} approvals · ${m[3]} segments`],
			[/^匹配 (\d+) \/ 共 (\d+) 条审批 · (\d+) 段 · 哈希链校验通过$/, m => `Matched ${m[1]} / ${m[2]} approvals · ${m[3]} segments · hash chain verified`],
			// 会话标签那一行：会话内条数与全机总数分开写，不然「共 N 条」会被当成这个会话的。
			[/^本会话 (\d+) 条 · 全机共 (\d+) 条审批 · (\d+) 段$/, m => `This session: ${m[1]} · ${m[2]} approvals on this machine · ${m[3]} segments`],
			[/^本会话 (\d+) 条 · 全机共 (\d+) 条审批 · (\d+) 段 · 哈希链校验通过$/, m => `This session: ${m[1]} · ${m[2]} approvals on this machine · ${m[3]} segments · hash chain verified`],
			[/^(\d+)–(\d+) \/ (\d+) 条$/, m => `${m[1]}–${m[2]} / ${m[3]} approvals`],
			[/^(\d+) 条$/, m => `${m[1]} entries`],
			[/^自定义（(\d+)）· 命中取最严的一档，不看先后$/, m => `Custom (${m[1]}) · strictest action wins, order does not matter`],
			[/^自定义（(\d+)）· 自上而下匹配，命中第一条后停止$/, m => `Custom (${m[1]}) · top-down; stop at the first match`],
			[/^预设（(\d+)）· 全部可改：改内容、换档位、停用都在这里$/, m => `Presets (${m[1]}) · all editable: content, action and enable/disable`],
			[/^预设（(\d+)）· 全部可改：换档位、停用都在这里，停用＝这一条不再拉高$/, m => `Presets (${m[1]}) · all editable: action and enable/disable; disabled = this row no longer raises the tier`],
			[/^(\d+) 条 · 预设形状也在这一张表里，可改可停用；命中取最严的一档，不看先后$/, m => `${m[1]} entries · built-in shapes are rows too; edit or disable them; the strictest action wins, order does not matter`],
			[/^(\d+) 条 · 自上而下匹配，命中第一条后停止$/, m => `${m[1]} entries · top-down; stop at the first match`],
			[/^这些路径没被当成信任根：(.+)$/, m => `These paths are not trust roots: ${m[1]}`],
			[/^模拟审批失败：(.+)$/, m => `Simulation failed: ${m[1]}`],
			[/^已列出 (\d+) 个提供方；(.+) 读不到模型$/, m => `Loaded ${m[1]} providers; ${m[2]} unavailable`],
			[/^已列出 (\d+) 个模型；选一个＝同时写回 provider 与 model$/, m => `Loaded ${m[1]} models; selecting one writes both provider and model`],
			[/^没读到模型目录（(.+)），请改用手填的 Provider／Model$/, m => `Cannot read the model catalog (${m[1]}); fill in Provider/Model manually.`],
			[/^没读到宿主配好的模型（(.+)），请手填下面两项。$/, m => `Cannot read the host's configured models (${m[1]}); fill in the two fields below.`],
			[/^受管权限档 (.+) 不在宿主当前权限表里：本插件不会接管任何会话。把下面这段加进你 profile 的 permission.presets（保留已有档），或把 gatedPresets 改成宿主已有的档，重启后生效。$/, m => `Managed permission tier(s) ${m[1]} are not in the host's catalog: this plugin will not manage any session. Add the snippet below to your profile's permission.presets (keep your existing tiers), or change gatedPresets to a tier the host has, then restart.`],
			[/^▲ 收起高级项（(\d+) 项）$/, m => `▲ Hide advanced (${m[1]})`],
			[/^▼ 高级（(\d+) 项）$/, m => `▼ Advanced (${m[1]})`],
			[/^共 (\d+) 条$/, m => `Total ${m[1]} entries`],
			[/^(\d+) 行$/, m => `${m[1]} line${m[1] === "1" ? "" : "s"}`],
			[/^(\d+) 项$/, m => `${m[1]} items`],
			[/^规则 (.+)$/, m => `Rule ${m[1]}`],
			[/^权限 (.+)$/, m => `Grant ${m[1]}`],
			// 详情条把「规则结果 允许 · 权限 auto」拼成一句；档位词先过字典，权限部分已在上面换成 Grant。
			[/^(.+) · Grant (.+)$/, m => `${uiText(m[1])} · Grant ${m[2]}`],
			[/^耗时 (.+)$/, m => `Duration ${m[1]}`],
			[/^已导出 (.+)$/, m => `Exported ${m[1]}`],
		);

		Object.assign(UI_EN, {
			"受管权限档": "Managed permission tiers",
			"只接管勾选的权限档；通常只勾「自动审批」。只读／工作区写／完全权限默认不接管。": "Only the checked tiers are managed; normally only Auto approval. Read-only / Workspace write / Full access are not managed by default.",
			"宿主没有返回权限目录；保存过的档仍会显示在这里。": "The host returned no permission catalog; saved tiers are still shown here.",
			"没有可接管的权限档；内置只读／工作区写／完全权限默认不接管。": "No manageable permission tiers; read-only / workspace-write / danger-full-access are not managed by default.",
			"隐藏配置变更": "Hide config changes",
			"隐藏人工答复": "Hide human answers",
			"开＝这一类不显示（默认开）；按事件类型筛选时照常显示": "On = this kind is hidden (default on); filtering by event type shows it anyway.",
			"你亲手答的那一行：同意还是拒绝（默认显示）": "The row for what you answered yourself: approved or rejected (shown by default).",
			"没答": "Not answered",
			"无应答通道": "No channel",
			"用户": "User",
			"内置": "Built-in",
			"未设置": "Not set",
			"AI 审查": "AI review",
			"脱敏遮出来的占位符都记在这里，可显示明文、可开关回写、可清空。": "Placeholders produced by redaction are listed here; show plaintext, toggle restore, or clear them.",
			"这张表里标着「预设」的行数：默认就在，能换档位、能停用": "Rows marked Preset in this table: present by default; change the action or disable them.",
			"哈希链校验通过": "hash chain verified",
			"宿主未提供该接口": "the host did not provide the endpoint",
			"MCP 工具": "MCP tools",
			"mcp:* 工具默认交 AI 审查；可在表里改档或停用": "mcp:* tools go to AI review by default; change the action or disable this row in the table.",
			"非 shell 且框架无法归类（MCP 工具见下一行）": "Non-shell tools the frame cannot classify (MCP tools have their own row below).",
		});
		UI_DYNAMIC.push(
			[/^(\d+) 条 · 用户行自上而下首条命中；预设行由事实触发，顺序不影响判定$/, m => `${m[1]} entries · user rows match top-down; preset rows are fact-triggered; order does not affect the verdict.`],
			[/^预设 (\d+)$/, m => `Presets ${m[1]}`],
			[/^(.+)：(.+)（可配）$/, m => `${uiText(m[1])}: ${uiText(m[2])} (configurable)`],
			[/^(.+)：(.+)（固定）$/, m => `${uiText(m[1])}: ${uiText(m[2])} (fixed)`],
			[/^匹配 (\d+) \/ 共 (\d+) 条 · (\d+) 段 · 哈希链校验通过$/, m => `Matched ${m[1]} / ${m[2]} entries · ${m[3]} segments · hash chain verified`],
			[/^人工答复：(.+)$/, m => `Answered by you: ${({ "同意（仅此一次）": "approved", "拒绝": "rejected", "没答（取消／关窗）": "not answered", "没有应答通道": "no approval channel" })[m[1]] ?? m[1]}`],
			[/^读不到审计：(.+)$/, m => `Audit unavailable: ${uiText(m[1])}`],
			[/^读不到敏感信息表：(.+)$/, m => `Sensitive vault unreadable: ${uiText(m[1])}`],
			// 批量删除：条数在文案里，只能按整句认。
			[/^(\d+) 条已选$/, m => `${m[1]} selected`],
			// 筛选开着时，被筛掉的已选要单独报一句：只报总数会让人以为选少了。
			[/^(\d+) 条已选（其中 (\d+) 条在当前筛选外）$/, m => `${m[1]} selected (${m[2]} outside this filter)`],
			[/^已选 (\d+) 条$/, m => `${m[1]} selected`],
			// 筛选结果与明文命中分开说：只报「筛出几条」时，人分不清是标签命中的还是明文命中的。
			[/^筛出 (\d+)\/(\d+) 条 · 其中 (\d+) 条按明文命中$/, m => `Showing ${m[1]}/${m[2]} · ${m[3]} matched on plaintext`],
			[/^筛出 (\d+)\/(\d+) 条$/, m => `Showing ${m[1]}/${m[2]}`],
			// 添加按钮的悬停说明：写的是「点下去会发生什么」，条数在句子里。
			[/^把框里这 (\d+) 个字符登记进本机表$/, m => `Register these ${m[1]} characters into the local vault`],
			// 重复登记不是失败，是「这条已经有了」——把占位符和分类一并说出来，人不用再去找。
			[/^这串已经在表里了（占位符 (.+)，分类「(.+)」），不用重复登记$/, m => `Already in the vault (placeholder ${m[1]}, category “${uiText(m[2])}”) — no need to register it again`],
			[/^全选可见（(\d+) 条）$/, m => `Select all ${m[1]} visible`],
			[/^取消全选（(\d+) 条）$/, m => `Deselect all ${m[1]}`],
			[/^没有匹配「(.+)」的条目$/, m => `No entry matches “${uiText(m[1])}”`],
			[/^删除选中（(\d+) 条）$/, m => `Delete selected (${m[1]})`],
			[/^删掉选中的 (\d+) 条映射？删了换不回明文。$/, m => `Delete ${m[1]} selected entries? Their placeholders will never resolve again.`],
			[/^给 (.+) 签发一次回写$/, m => `Issue one write-back for ${m[1]}`],
			[/^没签成：(.+)$/, m => `Not issued: ${uiText(m[1])}`],
			// 审计卡上处理陌生工具的入口：工具名是动态的，只能按整句认。
			// 「放行」＝表里还没有这个工具，加一行；「修改」＝已有行，换档。
			[/^放行：(.+)$/, m => `Release: ${m[1]}`],
			[/^修改：(.+)$/, m => `Change: ${m[1]}`],
			[/^已添加：(.+)$/, m => `Added: ${uiText(m[1])}`],
			[/^已修改：(.+)$/, m => `Changed: ${uiText(m[1])}`],
		);
		const PRESET_LABEL_ZH = {
			"read-only": "仅可查看",
			"workspace-write": "工作区内修改",
			"auto-approval": "自动审批",
			"auto": "自动审查",
			"danger-full-access": "完全权限",
		};
		const presetLabel = (name, fallback) => (uiEnglish() ? fallback : (PRESET_LABEL_ZH[name] ?? fallback));
		const normalizedText = (element) => String(element?.textContent ?? "").replace(/\s+/g, " ").trim();
		const directText = (element) => {
			const parts = [];
			for (const node of element?.childNodes ?? []) if (node.nodeType === 3) {
				const text = node.data.trim();
				if (text) parts.push(text);
			}
			return parts.join(" ");
		};

		function isPermissionMenu(menu) {
			const labels = new Set(Array.from(menu.querySelectorAll("button[role=\"menuitem\"]"), normalizedText));
			return Object.values(PERMISSION_LABEL_SETS).every(variants => variants.some(label => labels.has(label)));
		}
		function menuDrawsPresetGlyphs(menuItems) {
			const autoNames = PERMISSION_LABEL_SETS.auto;
			return menuItems.some(item => !autoNames.includes(normalizedText(item))
				&& Array.from(item.children ?? []).some(child => child.tagName === "SPAN" && child.querySelector("svg") !== null));
		}
		function isAutoMenuItem(element) {
			if (!element.matches("button[role=\"menuitem\"]") || !PERMISSION_LABEL_SETS.auto.includes(normalizedText(element))) return false;
			const menu = element.closest("[role=\"menu\"]");
			return menu !== null && isPermissionMenu(menu);
		}
		function isAutoTrigger(element) {
			if (!element.matches("button[aria-label]")) return false;
			const label = element.getAttribute("aria-label") ?? "";
			return /(?:访问模式|Access mode)[\s\S]*(?:Auto approval|自动审批)\s*$/i.test(label);
		}
		function createAutoGlyph(doc) {
			const span = doc.createElement("span");
			span.className = "dsa-frameAutoIcon";
			span.setAttribute("aria-hidden", "true");
			span.innerHTML = `<svg width="14" height="14" viewBox="0 0 16 16" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><path d="${SHIELD_PATH}" stroke="currentColor" stroke-width="1" stroke-linejoin="round"/><path d="${BOLT_PATH}" fill="currentColor"/></svg>`;
			return span;
		}
		function decorateSurface(doc, container, label, kind) {
			if (kind !== "option" && container.querySelector(".dsa-frameAutoIcon") === null) {
				container.insertBefore(createAutoGlyph(doc), container.firstChild);
			}
			if (label === null) return;
			if (!label.hasAttribute(ORIGINAL_LABEL_ATTRIBUTE)) label.setAttribute(ORIGINAL_LABEL_ATTRIBUTE, label.textContent ?? "");
			label.setAttribute(LABEL_ATTRIBUTE, "");
			const text = autoName(doc);
			if (label.textContent !== text) label.textContent = text;
		}
		function decorateSelector(doc, button) {
			if (PERMISSION_LABEL_SETS.auto.includes(directText(button))) {
				if (!button.hasAttribute(ORIGINAL_LABEL_ATTRIBUTE)) button.setAttribute(ORIGINAL_LABEL_ATTRIBUTE, directText(button));
				const text = autoName(doc);
				for (const node of button.childNodes) {
					if (node.nodeType === 3 && node.data.trim() !== "") {
						if (node.data !== text) node.data = text;
						break;
					}
				}
				button.setAttribute(LABEL_ATTRIBUTE, "");
			}
		}

		function decorateAutoPermissionIcons(doc) {
			const autoNames = PERMISSION_LABEL_SETS.auto;
			for (const marked of doc.querySelectorAll(`[${ICON_ATTRIBUTE}]`)) {
				const kind = marked.getAttribute(ICON_ATTRIBUTE);
				if ((kind === "menu" && !isAutoMenuItem(marked)) || (kind === "trigger" && !isAutoTrigger(marked))) {
					marked.removeAttribute(ICON_ATTRIBUTE);
					for (const glyph of Array.from(marked.children).filter(child => child.classList?.contains("dsa-frameAutoIcon"))) glyph.remove();
					for (const label of marked.querySelectorAll(`[${LABEL_ATTRIBUTE}]`)) label.removeAttribute(LABEL_ATTRIBUTE);
				}
			}
			for (const menu of doc.querySelectorAll("[role=\"menu\"]")) {
				if (!isPermissionMenu(menu)) continue;
				const items = Array.from(menu.querySelectorAll("button[role=\"menuitem\"]"));
				const drawsGlyphs = menuDrawsPresetGlyphs(items);
				for (const item of items) {
					if (!autoNames.includes(normalizedText(item))) continue;
					const label = Array.from(item.children).find(child => child.tagName === "SPAN"
						&& child.querySelector("svg") === null && autoNames.includes(normalizedText(child))) ?? null;
					if (drawsGlyphs) {
						item.setAttribute(ICON_ATTRIBUTE, "menu");
						decorateSurface(doc, item, label, "menu");
					}
					else {
						item.removeAttribute(ICON_ATTRIBUTE);
						for (const glyph of Array.from(item.children).filter(child => child.classList?.contains("dsa-frameAutoIcon"))) glyph.remove();
						if (label !== null) decorateSurface(doc, item, label, "option");
					}
				}
			}
			for (const button of doc.querySelectorAll("button[aria-label]")) {
				if (!isAutoTrigger(button)) continue;
				button.setAttribute(ICON_ATTRIBUTE, "trigger");
				decorateSurface(doc, button, Array.from(button.children).find(child => child.tagName === "SPAN"
					&& child.querySelector("svg") === null && autoNames.includes(normalizedText(child))) ?? null, "trigger");
				const aria = button.getAttribute("aria-label") ?? "";
				if (!button.hasAttribute(ORIGINAL_ARIA_ATTRIBUTE)) button.setAttribute(ORIGINAL_ARIA_ATTRIBUTE, aria);
				const localized = String(button.getAttribute(ORIGINAL_ARIA_ATTRIBUTE)).replace(/(?:Auto approval|Auto|自动审批)\s*$/i, autoName(doc));
				if (localized !== aria) button.setAttribute("aria-label", localized);
			}
			for (const listbox of doc.querySelectorAll("[role=\"listbox\"][aria-label]")) {
				if (!/^\/permission\s+(?:matches|匹配项)$/i.test((listbox.getAttribute("aria-label") ?? "").trim())) continue;
				for (const option of listbox.querySelectorAll("[role=\"option\"]")) {
					const label = option.firstElementChild && option.firstElementChild.tagName === "SPAN" ? option.firstElementChild : null;
					if (label === null || !autoNames.includes(normalizedText(label))) continue;
					decorateSurface(doc, option, label, "option");
				}
			}
			for (const button of doc.querySelectorAll("button[aria-haspopup=\"menu\"]")) {
				if (button.getAttribute("aria-label") !== null) continue;
				if (PERMISSION_LABEL_SETS.auto.includes(directText(button))) decorateSelector(doc, button);
			}
			for (const glyph of doc.querySelectorAll(".dsa-frameAutoIcon")) {
				const owner = glyph.parentElement;
				if (owner === null) continue;
				const kind = owner.getAttribute(ICON_ATTRIBUTE);
				if (!((kind === "menu" && isAutoMenuItem(owner)) || (kind === "trigger" && isAutoTrigger(owner)))) glyph.remove();
			}
			reportIconHealth(doc);
		}

		// 图标注入的健康状态：宿主权限控件在、图标没上去＝注入失效（宿主 UI 改版时发生）。
		// 失效必须可见——它过去是静默的，页面上一切照旧，没人知道图标已经不在。
		const iconHealth = { hostFound: false, injected: false };
		const iconHealthStatus = () => (iconHealth.hostFound ? (iconHealth.injected ? "ok" : "missing") : "idle");
		// 状态写在自己注入的那枚 <style> 上（F12 直接读），同时广播一跳给设置页等旁观者。
		// 宿主注入环境没有事件面时只写不播，绝不在注入的源码里抛错。
		function emitIconHealth(doc) {
			const status = iconHealthStatus();
			const style = Array.from(doc.querySelectorAll("style[data-plugin]"))
				.find(node => node.getAttribute("data-plugin-css") === `${PLUGIN_NAME}/permission-icon`) ?? null;
			if (style != null) style.setAttribute("data-icon-health", status);
			if (typeof globalThis.dispatchEvent !== "function") return;
			const event = typeof globalThis.CustomEvent === "function"
				? new globalThis.CustomEvent(ICON_HEALTH_EVENT, { detail: { status } })
				: typeof globalThis.Event === "function" ? new globalThis.Event(ICON_HEALTH_EVENT) : null;
			if (event != null) globalThis.dispatchEvent(event);
		}
		function reportIconHealth(doc) {
			const hostFound = Array.from(doc.querySelectorAll("[role=\"menu\"]")).some(isPermissionMenu)
				|| Array.from(doc.querySelectorAll("button[aria-label]")).some(isAutoTrigger);
			const injected = doc.querySelector(".dsa-frameAutoIcon") !== null;
			if (hostFound === iconHealth.hostFound && injected === iconHealth.injected) return;
			iconHealth.hostFound = hostFound;
			iconHealth.injected = injected;
			emitIconHealth(doc);
		}

		function iconStyles() {
			return ".dsa-frameAutoIcon{display:inline-flex;flex:none;width:14px;height:14px;align-items:center;justify-content:center;color:var(--dsw-alias-menu-icon, currentColor)}";
		}

		function installAutoPermissionIcon(doc) {
			if (doc == null) return () => { };
			for (const existing of doc.querySelectorAll("style[data-plugin]")) {
				if (existing.getAttribute("data-plugin") === PLUGIN_NAME) existing.remove();
			}
			const style = doc.createElement("style");
			style.setAttribute("data-plugin", PLUGIN_NAME);
			style.setAttribute("data-plugin-css", `${PLUGIN_NAME}/permission-icon`);
			style.textContent = iconStyles();
			doc.head?.appendChild(style);
			let active = true;
			let queued = false;
			const scan = () => {
				if (!active || queued) return;
				queued = true;
				globalThis.requestAnimationFrame(() => {
					queued = false;
					if (active) decorateAutoPermissionIcons(doc);
				});
			};
			decorateAutoPermissionIcons(doc);
			// 监听面收到应用容器：权限控件只可能出现在 body 里，整棵 documentElement 的
			// childList＋characterData 常驻扫描是白付的开销。<html lang> 单独一条只监听
			// 属性的观察者——界面切语言时仍要重扫（图标文案跟着语言走）。
			const observers = [];
			if (globalThis.MutationObserver != null) {
				const subtree = new globalThis.MutationObserver(scan);
				subtree.observe(doc.body ?? doc.documentElement, {
					attributes: true, attributeFilter: ["aria-label"], characterData: true, childList: true, subtree: true,
				});
				observers.push(subtree);
				if (doc.documentElement != null && doc.body != null) {
					const locale = new globalThis.MutationObserver(scan);
					locale.observe(doc.documentElement, { attributes: true, attributeFilter: ["lang"] });
					observers.push(locale);
				}
			}
			return () => {
				active = false;
				for (const one of observers) one.disconnect();
				iconHealth.hostFound = false;
				iconHealth.injected = false;
				emitIconHealth(doc);
				style.remove();
			};
		}

		// ── 配置页 ──────────────────────────────────────────────────────────
		// DEFAULTS 必须与 lib/index.js 的 Config schema 默认值一致。
		// form.state.value 是 host 解析后的值（schema 默认 → 组合基线 → 用户层），
		// 正常情况下每个字段都有值；DEFAULTS 只兜底极端缺失。
		// 🔴 浏览器半边 require 不到 lib/frame/config-defaults.js（宿主 __ModuleLoader__ 只给宿主包），
		// 所以下面这些数字是那张表的**第二份字面量**——逐键对拍＝test/unit/config-defaults.test.mjs，
		// 漂了那儿红。字段上的 min／max 同理。
		const DEFAULTS = {
			enabled: true,
			mode: "auto",
			gatedPresets: ["auto-approval"],
			reviewerSource: "session",
			reviewerProvider: "",
			reviewerModel: "",
			reviewerMaxTokens: 2048,
			reviewerTimeoutMs: 20000,
			evidenceBudget: 24000,
			reviewRules: [],
			commandRules: [],
			fileRules: [],
			networkRules: [],
			toolRules: [],
			sensitiveRules: [],
			sensitiveDetect: true,
			autoRestoreSecrets: false,
			fastJudge: true,
			fastJudgeMaxTokens: 256,
			fastJudgeTimeoutMs: 3000,
			explainMaxTokens: 2048,
			retentionDays: 90,
			maxTotalBytes: 536870912,
			maxSegmentBytes: 52428800,
			auditTab: true,
			explainNoThinking: true,
			devTrace: true,
		};

	// 一张表一个平面，行＝{action, match, ops}。四档对每个平面都一样：
	// `release` 是真放行（人拍的板），`ai` ＝交模型判一次、命中即终局，`ask` ＝问你，
	// `deny` ＝直接拒。遮不遮与档位无关：敏感面命中就遮，档位只管遮完之后怎么处置。
		const ACTION_META = {
			release: { label: "允许", tone: "chipAllow", note: "直接放行：不调模型、不弹面板，这一步就此定掉（结果该遮还是遮）" },
			ai: { label: "AI", tone: "chipAsk", note: "交模型判一次：命中即终局，模型否决或没把握时转人工；后面的行不再表态" },
			ask: { label: "人工", tone: "chipAsk", note: "直接弹给你确认，AI 不再判" },
			deny: { label: "拒绝", tone: "chipBlock", note: "直接拒绝，工具收到拒绝原因" },
		};
		// 旧配置里存的档位名往现在这套折：allow 折成 ai，而 ai 自 0.6.3 起是**终局路由**
		//（交模型判一次、命中即终局），不是「不拦、继续往下走」；redact 那一档已删
		//（命中就遮是这一层自己在做的事，不再是选项）。
		// 旧档位名与同义写法折成现在的四档。这张表必须和 lib/frame/policy.js 的
		// ACTION_WORDS 同义——宿主认得的词，页面也必须认得，否则手写的行会被显示成
		// 另一档、再保存一次就把原意改掉。回归 client.test 按字面锁住两侧。
		const FOLD_ACTION = {
			allow: "ai", redact: "ask", permit: "release", block: "deny", confirm: "ask", human: "ask",
			允许: "release", 直接放行: "release", 放行: "release",
			模型: "ai", 交ai: "ai", 评审: "ai",
			人工: "ask", 询问: "ask", 确认: "ask",
			拒绝: "deny", 拦截: "deny", 禁止: "deny",
		};
		// 省略档位词（ai/ask/deny/release）与同义词一起构成字符串规则的动词表。
		const RULE_VERB = new RegExp(`^\\s*(${Object.keys(FOLD_ACTION).join("|")}|ai|ask|deny|release)\\s+(.*)$`, "i");
		const OP_LABEL = { read: "读取", write: "写入", delete: "删除" };
		// 网络面跟文件面同一形状：一行一个目的地归属，行内四格动作——
		// 下载／远端只读／上行／远端执行。方向判不出不占格，按整行档表态（文件面 exec 同法）。
		// 空格＝这一行对这一格不表态、继续往下走，不是第五档。
		const NETWORK_OPS = ["download", "remote-read", "upload", "remote-exec"];
		const NETWORK_OP_LABEL = {
			download: "下载", "remote-read": "远端只读", upload: "上行", "remote-exec": "远端执行",
		};
		// 一句话规则行的主语：读出来就是规则本身的意思，不需要读者去对列。
		const SENT_NOUN = { command: "命令", file: "路径", network: "域名或 IP", tool: "工具", sensitive: "内容" };
		// 摘要列表按这条顺序展示四张表；sensitive 表直接嵌在「敏感保护」卡里。
		const RULE_KEYS = [
			{ plane: "command", key: "commandRules" },
			{ plane: "file", key: "fileRules" },
			{ plane: "network", key: "networkRules" },
			{ plane: "tool", key: "toolRules" },
		];
		const RULE_KEY_OF = {
			command: "commandRules", file: "fileRules", network: "networkRules", tool: "toolRules", sensitive: "sensitiveRules",
		};
		// 兜底行的 preset 键（与 lib/frame/policy.js 的 `COMMAND_FALLBACK_PRESET`／
		// 网络面那条 `network:unknown` 逐字相同）。键是稳定标识，**不是显示名**：
		// 显示名随时会改，键一动用户改过的档位就对不上号。它们固定末位、可改档、不可删、不可上移——
		// 页面上没有删除入口，也没有拖动把手。
		const FALLBACK_PRESET_OF = {
			command: "command:fallback",
			network: "network:unknown",
		};
		const isFallbackRow = (plane, row) => FALLBACK_PRESET_OF[plane] !== undefined
			&& row?.preset === FALLBACK_PRESET_OF[plane];
		const PLANES = {
			command: {
				title: "命令安全", placeholder: "git push",
				desc: "一条命令一行：命令名＋四档＋开关。表内自上而下，先命中那条说话。",
				tip: "这一张表只看程序名，不看这次动的是哪个文件；动的是哪儿由文件表判，两张表取最严。",
			},
			file: {
				title: "文件安全", placeholder: "%USERPROFILE%\\.cache\\myapp\\", ops: true,
				desc: "表内自上而下，先命中那条说话；每条路径按读／写／删三格各点一档。",
				tip: "~ ＝家目录；单个 * 只匹配一级，连续两个 * 匹配任意层级；以 / 或 \\ 结尾＝该目录及其全部内容。路径行只接受这几种写法，不能写正则。",
			},
			network: {
				title: "网络安全", placeholder: "*.example.com",
				desc: "一行一个目的地归属，行内四格按动作各点一档；表内自上而下，命中即停，空格子继续往下走。",
				tip: "用户写的 IP／域名行排在类别行前面；本机／内网／公网／判不出四行平行排在后面，判不出那行固定末位、兼兜底，没有第五行。域名和 IP 按判定出的归属落同一行。方向判不出不占格，按这一行的整行档处理。具名行按主机名或 IP 匹配：api.example.com、*.example.com；不支持端口、路径和局部通配。",
			},
			tool: {
				title: "工具规则", placeholder: "mcp:*",
				desc: "按工具名控制，例如整个 MCP 工具族。",
				tip: "按工具名匹配：bash、write、mcp:*（整个 MCP 族）。",
			},
			sensitive: {
				title: "检测规则", placeholder: "re:\\bAKIA[0-9A-Z]{16}\\b",
				desc: "认出内容里的凭据形状，命中就先遮成占位符，再按档位处置。",
				tip: "预设 9 条形状（私钥／JWT／AWS key／Bearer／服务密钥／凭据赋值／连接串／邮箱／身份证号）就在这张表里，改正则、换动作、停用都在行上动。脱敏顶掉的是这一行匹配到的整段，要只遮值就把正则写成只匹配值；带 * 的通配行定位不到具体一段，只能拒绝或允许。",
			},
		};
		// 审计里的 `layer` 字段和页面用同一套名字，跑一次就能对上第几步。
		// 第一行不再摆层级；这张表留作「规则来源」与导出件共用。必须和
		// lib/frame/audit.js 的 LAYER_TEXT 逐字相同——导出件和页面说两套名字就等于
		// 「一个层级两个编号」。回归 client.test 里按字面比对两份表锁住。
		const LAYER_LABEL = {
			floor: "内置规则", rules: "自定义", fact: "框架校验", host: "客户端返回",
			fast: "AI 快判", deep: "AI 深评", human: "人工", redact: "结果脱敏",
			lifecycle: "生命周期", config: "配置变更", audit: "审计维护", none: "未判定",
		};
		// 「判定阶段」与「规则来源」是两根轴：规则表、框架校验、快判、深评、人工……
		// 规则内部再分来源（内置规则／自定义），不把来源当成阶段。
		const LAYER_STAGE = {
			floor: "规则", rules: "规则", fact: "框架校验", host: "客户端返回",
			fast: "AI 快判", deep: "AI 深评", human: "人工", redact: "结果脱敏",
			lifecycle: "生命周期", config: "配置变更", audit: "审计维护", none: "未判定",
		};
		// 证据装不下而转人工的那条**根本没调过模型**，界面却按 layer=deep
		// 显示「AI 深评」——等于替一次不存在的调用立牌子。台账 aiCalls 记的是真实调用次数，
		// 为 0 就把这格如实标成「未送」，层名本身不动（不新增层值，免得两套表对不上）。
		const LAYER_UNSENT = { fast: "AI 快判（未送）", deep: "AI 深评（未送）" };
		const layerTextOf = entry => {
			if (entry?.aiCalls === 0 && LAYER_UNSENT[entry.layer] !== undefined)
				return LAYER_UNSENT[entry.layer];
			return LAYER_STAGE[entry.layer] ?? entry.layer ?? "";
		};
		// 规则来源只对规则表里的命中成立；外项目闸是事实闸，不是自定义行。
		const FOREIGN_RULE_PREFIX = "别的项目根且未点名";
		const ruleSourceOf = entry => {
			if (entry?.layer === "floor")
				return LAYER_LABEL.floor;
			if (entry?.layer === "rules")
				return String(entry?.rule ?? "").startsWith(FOREIGN_RULE_PREFIX) ? "外项目闸" : LAYER_LABEL.rules;
			return "";
		};
		// 台账里的 `rule` 是一整句「命中规则 X ｜ 规则结果 Y」；详情条把两半拆开摆。
		// 旧记录可能只有半句（没有「命中规则」前缀或没有「｜规则结果」），两半各按空处理。
		const ruleBitsOf = entry => {
			const raw = String(entry?.rule ?? "").trim();
			if (raw === "")
				return null;
			const sep = raw.search(/｜\s*规则结果/);
			return {
				hit: (sep < 0 ? raw : raw.slice(0, sep)).replace(/^命中规则\s*/, "").trim(),
				result: sep < 0 ? "" : raw.slice(sep).replace(/^｜\s*规则结果\s*/, "").trim(),
			};
		};
		// 第一行只留结果／事件类型／编号／时间；这条详情条承载这次调用的判定事实：
// 有命令时先报工具名，再从左到右读判定；耗时接在最后（有值才出现）。
// 理由不再上卡片：它和「命中规则」说的是同一批行，摆两遍只会让人以为是第二套规则；
// 原始台账仍保留 reasons 字段，排查时看 JSONL。
		const entryDetailOf = (entry, extras = {}) => {
			const stage = layerTextOf(entry);
			const source = ruleSourceOf(entry);
			const rule = ruleBitsOf(entry);
			const tool = String(extras.tool ?? "");
			const duration = entry?.durationMs !== undefined
				? `${(Number(entry.durationMs) / 1000).toFixed(1)}s`
				: "";
			const bits = [];
			const sep = () => bits.push(h("span", { key: `sep-${bits.length}`, className: "dsa-entryDetailSep" }, "·"));
			const item = (key, label, value, valueClass) => {
				if (bits.length > 0)
					sep();
				bits.push(h("span", { key: `${key}-label`, className: "dsa-entryDetailLabel" }, label),
					h("span", { key: `${key}-value`, className: valueClass ?? "dsa-entryDetailValue" }, value));
			};
			if (tool !== "")
				item("tool", "工具", tool, "dsa-entryDetailTool");
			if (stage !== "")
				item("stage", "判定阶段", stage, "dsa-entryDetailBadge");
			if (source !== "")
				item("source", "规则来源", source, "dsa-entryDetailBadge");
			if (rule !== null && rule.hit !== "" && rule.hit !== "无")
				item("hit", "命中规则", rule.hit);
			if (rule !== null && rule.result !== "")
				item("result", "规则结果", rule.result + (entry.grant ? ` · 权限 ${entry.grant}` : ""));
			else if (entry.grant)
				item("grant", "权限", String(entry.grant));
			if (duration !== "")
				item("duration", "耗时", duration);
			if (extras.more !== undefined && extras.more !== null)
				bits.push(extras.more);
			return bits.length === 0 ? null : h("div", { className: "dsa-entryDetail" }, ...bits);
		};
		// 这条 message 是不是模型说的话。快判／深评的文案是模型生成，规则放行、人工答复、
		// 宿主回执的文案是插件自己写的——给它们也盖「AI 评审」就是在台账上替人认领了一句话。
		// `aiCalls === 0`（证据装不下而转人工）根本没调过模型，也不算。
		const isAiNote = entry => (entry?.layer === "deep" || entry?.layer === "fast") && entry?.aiCalls !== 0;
		// 判定链：卡片按这条链排，流程条先告诉用户「哪一步可配、哪一步说了算」。
		// 预设行不再单列一格——它在页面上就是每张规则表置顶那几行标着「预设」的行，
		// 单列一格会让人以为是另一套规则，还会让页面链／台账／模拟审批出现两套编号。
		const LADDER = [
			{ step: "0", name: "是否接管", who: "会话权限档", card: "preset", configurable: true },
			{ step: "1", name: "安全规则", who: "内置规则＋自定义规则（含只读举证行）", card: "rules", configurable: true },
			{ step: "2", name: "AI 快判", who: "小模型", card: "review", configurable: true },
			{ step: "3", name: "AI 深评", who: "跟随会话／指定预设", card: "review", configurable: true },
			{ step: "4", name: "人工", who: "宿主审批面板", card: "preset", configurable: false },
			{ step: "5", name: "结果脱敏", who: "检测规则命中→先遮，再按档位问／放／拦", card: "sensitive", configurable: true },
		];
		// 「评审模型」一行：从宿主已注册的模型里挑，选完写回 reviewerProvider＋reviewerModel。
		// 没有 key ⇒ 不登记进 FIELDS（否则草稿里多一枚 undefined 键）。
		const MODEL_PICKER_FIELD = {
			type: "modelPicker", label: "评审模型",
			dependsOn: { key: "reviewerSource", value: "preset" },
		};
		const SECTIONS = [
			{
				id: "preset",
				title: "接管与模式",
				desc: "本插件只在客户端「权限」档为「自动审批」的会话里接管。新会话默认用哪个档在客户端设置的「权限」里选，改完只对之后新建的会话生效；当前会话用 /permission 切换。这一档下 AI 先审再放行：模型没有结论、或必须强制人工，仍然回到你手上确认。",
				fields: [
					{ key: "enabled", type: "switch", head: true, label: "启用本插件", hint: "关掉后本插件不拦不判、也不记账；当前会话若在「自动审批」档，命令会直接执行——该档沙箱已是全盘，宿主不再弹审批" },
							{
						key: "mode", type: "segmented", label: "审批级别",
						hint: "全放通＝命令不经拦截直接执行，只在台账记一条；规则＝规则表自行放行或拒绝，须人工的直接交你判决，可交 AI 的也由你判决，AI 只给出意见；规则＋AI＝规则表自行放行或拒绝，须人工的直接交你判决，可交 AI 的由 AI 判决，AI 也无结论时由你判决",
						options: [{ value: "off", label: "全放通" }, { value: "advise", label: "规则" }, { value: "auto", label: "规则＋AI" }],
					},
				],
			},
			{
				id: "rules",
				title: "安全规则",
				desc: "表内自上而下，先命中那条说话；表间取最严：拒绝＞人工＞交 AI＞允许。一张表全没命中＝没人放行，交模型判。",
				fields: [
					{ key: "commandRules", type: "rules", plane: "command" },
					{ key: "fileRules", type: "rules", plane: "file" },
					{ key: "networkRules", type: "rules", plane: "network" },
					{ key: "toolRules", type: "rules", plane: "tool" },
				],
			},
			{
				id: "review",
				title: "AI 审查",
				desc: "规则没定论时由模型判断：证据（事实、目标、git 状态、你说过的授权）交给它，它只能说放行、否决或升级。开启后每次审查有少量 token 消耗。",
				fields: [
					{
						key: "reviewerSource", type: "segmented", label: "谁来做评审",
						hint: "跟随会话＝用当前对话同一个模型；指定预设＝从下面挑一个已配好的模型",
						options: [{ value: "session", label: "跟随会话" }, { value: "preset", label: "指定预设" }],
					},
					// 选「指定预设」时优先给这一行：从宿主已注册的 provider＋model 里挑。
					MODEL_PICKER_FIELD,
					// 目录读不到时才退回到手填（两条自由文本，值仍写回同一对键）。
					{ key: "reviewerProvider", type: "text", label: "Provider", hint: "手填：宿主注册名，如 deepseek", dependsOn: { key: "reviewerSource", value: "preset" }, fallbackOnly: true },
					{ key: "reviewerModel", type: "text", label: "Model", hint: "手填：模型 id，如 deepseek-chat", dependsOn: { key: "reviewerSource", value: "preset" }, fallbackOnly: true },
					{ key: "explainNoThinking", type: "switch", label: "AI 解读跳过思考", hint: "审批卡上的「AI 解读」禁用思考。" },
					{ key: "fastJudge", type: "switch", label: "启用 AI 快判", hint: "只有一条命令、而且只写不删时，先问一次小模型；它只能说放行或升级，升级后走深评" },
					{ key: "reviewRules", type: "list", label: "自定义审查规则", hint: "每行一条，追加给模型的提示词末尾；只能加限制，不能放宽。例：禁止删除 .git 目录" },
					{ key: "reviewerMaxTokens", type: "number", label: "深评输出上限（token）", min: 64, max: 4096, hint: "要装下判定结论和理由；512 容易截断，2048 起；调大只多花输出费", advanced: true },
					{ key: "reviewerTimeoutMs", type: "number", label: "深评超时（毫秒）", min: 1000, max: 120000, hint: "超过就算评审失败，转人工确认；20000＝20 秒", advanced: true },
					{ key: "evidenceBudget", type: "number", label: "证据预算（字符）", min: 2000, max: 48000, hint: "送给深评的上下文上限，最多 48000 字符；越大越准但越贵", advanced: true },
					{ key: "fastJudgeMaxTokens", type: "number", label: "快判输出上限（token）", min: 64, max: 1024, hint: "快判只回一个 JSON，256 够用", advanced: true },
					{ key: "fastJudgeTimeoutMs", type: "number", label: "快判超时（毫秒）", min: 500, max: 30000, hint: "超时即升级到深评，不拦人", advanced: true },
					{ key: "explainMaxTokens", type: "number", label: "AI 解读输出上限（token）", min: 1024, max: 2048, hint: "一次解读token上限大小；调大只多花输出费", advanced: true },
				],
			},
			{
				id: "sensitive",
				title: "敏感保护",
				desc: "这一卡两件事，平行看：「检测规则」认出内容里的凭据形状，「敏感信息」记着遮出来的占位符。命中就先遮，再按你选的处置方式办——默认问你拒绝还是允许。",
				fields: [
					{ key: "sensitiveDetect", type: "switch", head: true, label: "启用检测与处置", hint: "关掉＝整张检测规则表不再表态，工具返回原样进模型上下文" },
					{ key: "autoRestoreSecrets", type: "switch", label: "写完之后自动把占位符换成真值", hint: "默认关闭：关着＝模型调 aaf_secret 才换（文件和命令都走它）；打开＝写完普通文件自动换、不问就落盘，命令里仍要调 aaf_secret" },
					{ key: "sensitiveRules", type: "rules", plane: "sensitive" },
				],
			},
			{
				id: "audit",
				title: "审计中心",
				desc: "每次调用、每条规则命中、每个人工答复和工具最终结果都进哈希链台账（按天分段）；「判定阶段」和「规则来源」说明它在判定链上的哪一步。",
				fields: [
					{ key: "auditTab", type: "switch", label: "会话标签", hint: "在会话头部加一个「审计」标签，只列这个会话的判定记录；关掉只影响这个入口，台账照旧写" },
					{ key: "devTrace", type: "switch", label: "判定存根", hint: "把转人工／被拒那次判定的现场留在本机：分段、目标判定、命中的行、送审的卡和原话，以及送审证据原文（已脱敏，可能含脚本正文）。默认开启，只留三天，不进正式台账。" },
					{ key: "retentionDays", type: "number", label: "保留天数", min: 1, max: 3650, hint: "超过天数的旧记录会被裁掉，只留一条「已裁掉」的记号", advanced: true },
					{ key: "maxTotalBytes", type: "number", label: "总大小上限（字节）", min: 1048576, hint: "超限从最旧的段开始裁；默认 512MB", advanced: true },
					{ key: "maxSegmentBytes", type: "number", label: "单段上限（字节）", min: 1048576, hint: "当天段写到这个大小就换下一个序号；默认 50MB", advanced: true },
				],
			},
		];
		// 「评审模型」不是一枚配置键：它一次写回 reviewerProvider ＋ reviewerModel 两个键，
		// 所以不登记进 FIELDS——登记了草稿里会多出一个 undefined 键，保存时凭空写坏一项。
		const FIELDS = SECTIONS.flatMap(section => section.fields).filter(field => field.key !== undefined);

		const RANGE_OPTIONS = [
			{ value: "all", label: "全部时间" },
			{ value: "today", label: "今天" },
			{ value: "7d", label: "近 7 天" },
			{ value: "30d", label: "近 30 天" },
		];
		const DECISION_OPTIONS = [
			{ value: "", label: "全部处置" },
			{ value: "allowed", label: "已放行" },
			{ value: "ask", label: "转人工" },
			{ value: "blocked", label: "已拦截" },
			{ value: "approved", label: "已批准" },
			{ value: "rejected", label: "已拒绝" },
			{ value: "cancelled", label: "没答" },
			{ value: "unavailable", label: "无应答通道" },
			{ value: "failed", label: "失败" },
			{ value: "delegated", label: "未接管" },
			{ value: "info", label: "信息" },
		];
		// 事件类型只有这几类；命令／文件／网络是规则面，不是事件类型，别塞进这只下拉。
		const CATEGORY_LABEL = {
			tool: "工具调用", command: "命令安全", file: "文件安全", network: "网络安全",
			sensitive: "敏感信息表", approval: "人工审批", config: "配置变更",
			lifecycle: "生命周期", audit: "审计维护",
		};
		const CATEGORY_OPTIONS = [
			{ value: "", label: "全部事件类型" },
			{ value: "tool", label: CATEGORY_LABEL.tool },
			{ value: "approval", label: CATEGORY_LABEL.approval },
			{ value: "sensitive", label: CATEGORY_LABEL.sensitive },
			{ value: "config", label: CATEGORY_LABEL.config },
			{ value: "lifecycle", label: CATEGORY_LABEL.lifecycle },
			{ value: "audit", label: CATEGORY_LABEL.audit },
		];
		// 判定阶段只放拍板的那几步：规则（内置＋自定义）／框架校验／快判／深评／人工。
		// 客户端返回、结果脱敏、生命周期这些是结果与后处理，不是「谁判的」，不混进这只下拉。
		const LAYER_OPTIONS = [
			{ value: "", label: "全部阶段" },
			{ value: "rule", label: "规则" },
			{ value: "fact", label: "框架校验" },
			{ value: "fast", label: "AI 快判" },
			{ value: "deep", label: "AI 深评" },
			{ value: "human", label: "人工" },
		];
		const DECISION_LABEL = Object.fromEntries(DECISION_OPTIONS.map(item => [item.value, item.label]));

		/** Same filter object + anchor → same query string, so the effect can key on it. */
		// `extra` 只给会话标签用：`sessionId` 把范围收到一个会话，`limit` 一次读全（那里不分页）。
		// 不传就是设置页那套默认（50 条／一页），两个调用点共用一份拼参逻辑，不会各写一份漂掉。
		function auditQuery(filters, anchor, extra) {
			const params = new URLSearchParams();
			const now = Number(anchor) || Date.now();
			if (filters.range === "today") {
				const start = new Date();
				start.setHours(0, 0, 0, 0);
				params.set("from", String(start.getTime()));
			}
			else if (filters.range === "7d")
				params.set("from", String(now - 7 * 86400000));
			else if (filters.range === "30d")
				params.set("from", String(now - 30 * 86400000));
			if (filters.decision) params.set("decision", filters.decision);
			if (filters.layer) params.set("layer", filters.layer);
			if (filters.category) params.set("category", filters.category);
			// Boot / config / human rows are bookkeeping, not the decisions the operator
			// comes here to read: hidden by default, each with its own switch. Choosing
			// any category explicitly shows that category unfiltered.
			const hidden = [];
			if (filters.hideBoot !== false) hidden.push("lifecycle.boot");
			if (filters.hideConfig !== false) hidden.push("config.changed");
			if (filters.hideHuman !== false) hidden.push("approval.answer");
			if (hidden.length > 0 && !filters.category) params.set("hide", hidden.join(","));
			if (filters.q.trim()) params.set("q", filters.q.trim());
			if (typeof extra?.sessionId === "string" && extra.sessionId !== "") params.set("sessionId", extra.sessionId);
			params.set("offset", String(filters.offset || 0));
			params.set("limit", String(extra?.limit ?? 50));
			return params.toString();
		}

		/** * 两段式刷新：列表与计数并行发，各自回来各画各的。
		 * 「共 N 条」要读全部分片，所以列表带 `counts=0`——宿主只读最近那几段，列表先出来；
		 * 数字那几格先写「统计中」，计数回来只回填那几格，列表不重排、不闪。
		 * 两段不再串成一条链，耗时不再相加；计数失败也只让那几格停在「统计中」。
		 */
		function loadAudit(query, sessionId, handlers) {
			let alive = true;
			const params = new URLSearchParams();
			if (typeof sessionId === "string" && sessionId !== "") params.set("sessionId", sessionId);
			const readJson = response => {
				if (!response.ok) throw new Error(`HTTP ${response.status}`);
				return response.json();
			};
			const options = { credentials: "same-origin", cache: "no-store" };
			// 列表与计数互不依赖，并行发出；原来串成一条链，两段耗时直接相加。
			fetch(`${AUDIT_ROUTE}?${query}&counts=0`, options)
				.then(readJson)
				.then(body => {
					if (alive === false) return;
					if (body?.ok !== true) throw new Error(body?.error ?? "宿主读审计失败");
					handlers.list(body);
				})
				.catch(cause => { if (alive) handlers.fail(cause); });
			fetch(`${AUDIT_COUNTS_ROUTE}?${params.toString()}`, options)
				.then(readJson)
				.then(count => { if (alive) handlers.counts(count?.ok === true ? count : null); })
				.catch(() => { if (alive) handlers.counts(null); });
			return () => { alive = false; };
		}

		/** * 敏感信息表：脱敏换来的占位符。
		 * 明文默认不出这行——只给头 4 字与长度，点「显示」才单条取一次（宿主那边记一条
		 * sensitive.revealed，谁看过哪条凭据是可查的）。「回写」是这一条能不能被换回明文。
		 */
		// 浅蓝开关：规则行的「启用中／已停用」与敏感信息行的「自动回写」共用同一颗。
		// 不用 <button>：宿主给 button 的基线样式（方角／内边距）会盖掉胶囊形；
		// 几何与颜色一律写成行内样式，宿主样式表压不到它。
		function Toggle({ id, checked, onChange, disabled, title, className }) {
			const on = checked === true;
			const off = disabled === true;
			// 用 SVG 画：圆角写在 <rect rx>、圆写在 <circle r>，宿主样式表改不动图形本身。
			return h("span", {
				id, title,
				role: "switch",
				tabIndex: off ? -1 : 0,
				"aria-checked": on ? "true" : "false",
				className: `dsa-switch${on ? " is-on" : ""}${className ? ` ${className}` : ""}`,
				style: {
					// 外层保留 44×24 的点击热区，里面画小一号的轨道；SVG 居中，缩的是视觉分量不是可点面积。
					display: "inline-flex", alignItems: "center", justifyContent: "center",
					width: 44, height: 24, flex: "none",
					cursor: off ? "default" : "pointer", opacity: off ? 0.45 : 1,
					verticalAlign: "middle",
				},
				onClick: () => { if (!off) onChange(!on); },
				onKeyDown: event => {
					if (off || (event.key !== "Enter" && event.key !== " "))
						return;
					event.preventDefault();
					onChange(!on);
				},
			}, h("svg", { width: 36, height: 20, viewBox: "0 0 36 20", style: { display: "block" } },
				h("rect", {
					x: 0.5, y: 0.5, width: 35, height: 19, rx: 9.5, ry: 9.5,
					fill: on ? "#5A9BE8" : "#E5E7EB",
					stroke: on ? "#5A9BE8" : "#D7DADE",
				}),
				// 粒子半径 7、圆心 10/26：距轨道内沿左右各 2px、上下各 2px，不会探出框外。
				h("circle", { cx: on ? 26 : 10, cy: 10, r: 7, fill: "#fff", stroke: "rgba(0,0,0,.12)" })));
		}

		function SecretVault({ secrets, onReveal, onRevealMany, onHide, onRestore, onRemove, onGrant, onClear, confirmClear, onConfirmClear, picked, onPick, onPickMany, onRemovePicked, confirmRemove, onConfirmRemove, onMarkFalse, confirmFalse, onConfirmFalse, onUnmarkFalse, onSearchPlain, onAdd, onBack }) {
			const rows = Array.isArray(secrets.entries) ? secrets.entries : [];
			// 选中态按 token 存在上层：列表随刷新重排，选中的是「哪几条」而不是「第几行」。
			const picks = picked ?? {};
			// 筛选词：一张表几十条时，靠翻找定位比靠打字慢得多。它只决定画哪几行，不动表本身。
			const [query, setQuery] = react.useState("");
			// 连选锚点：按住 shift 点另一行时，从这一行选到那一行。存 token 不存下标，
			// 删除或刷新让列表重排之后锚点还认得同一条。
			const [anchorAt, setAnchorAt] = react.useState("");
			// 明文命中：页面只有前四字，搜地址／后半段只能问宿主。回来的只有 token，没有明文。
			const [plainHits, setPlainHits] = react.useState({ keyword: "", tokens: [] });
			// 登记用的分类：这张表唯一的整理手段，不能靠形状猜。沿用上次选的那个。
			// 第一次停在「未分类」——它明说「还没归过」，不会伪装成一个内容类型。
			const [addLabel, setAddLabel] = react.useState("未分类");
			const [labelOpen, setLabelOpen] = react.useState(false);
			// 「自己写一个…」选中后，分类那块按钮原地变输入框，不另起一行。
			const [customOpen, setCustomOpen] = react.useState(false);
			const [customLabel, setCustomLabel] = react.useState("");
			const [addError, setAddError] = react.useState("");
			// 刚登记的那条：落盘后淡淡标一下，下一次操作就撤掉，不设倒计时。
			const [justAdded, setJustAdded] = react.useState("");
			// 防竞态的一次性盒子：连打几个字会压着发几次查询，只认最后一次的回话。
			const [askBox] = react.useState(() => ({ seq: 0, timer: 0 }));
			const askPlain = keyword => {
				if (typeof onSearchPlain !== "function")
					return;
				askBox.seq += 1;
				const mine = askBox.seq;
				if (typeof globalThis.clearTimeout === "function")
					globalThis.clearTimeout(askBox.timer);
				if (keyword.trim().length < 2) {
					setPlainHits({ keyword: "", tokens: [] });
					return;
				}
				askBox.timer = globalThis.setTimeout(() => {
					Promise.resolve(onSearchPlain(keyword.trim())).then(tokens => {
						if (mine !== askBox.seq)
							return;
						setPlainHits({ keyword: keyword.trim(), tokens: Array.isArray(tokens) ? tokens : [] });
					}).catch(() => {});
				}, 120);
			};
			const keyword = query.trim().toLowerCase();
			// 一次拼完再统一转小写。早先写成「模板串前半段 + 后半段.toLowerCase().includes(...)」，
			// 布尔结果被 `+` 拼成字符串（"…true"）返回给 filter，非空即真 ⇒ 筛选恒真、框里打什么都是全表。
			const haystackOf = row => [row.token, row.label, row.detector, row.source, row.head, row.chars]
				.filter(value => value !== undefined && value !== null && value !== "")
				.join(" ").toLowerCase();
			// 明文命中只在它对应同一个筛选词时才算数：改了词、新回话还没到，不能用上一轮的 token 充数。
			const hitTokens = plainHits.keyword !== "" && plainHits.keyword.toLowerCase() === keyword
				? new Set(plainHits.tokens) : new Set();
			const shown = keyword === "" ? rows : rows.filter(row => haystackOf(row).includes(keyword) || hitTokens.has(row.token));
			const plainHitCount = shown.filter(row => hitTokens.has(row.token)).length;
			const shownPicked = shown.filter(row => picks[row.token] === true).length;
			const pickedCount = rows.filter(row => picks[row.token] === true).length;
			// 被筛选挡在外面的已选：不清、不藏，写明条数——否则人会以为刚选的丢了。
			const offscreenPicked = pickedCount - shownPicked;
			const allPicked = shown.length > 0 && shownPicked === shown.length;
			const shownTokens = shown.map(row => row.token);
			// 只认还在表里的那几条：删掉的 token 会留在 picks 里，按它去取明文只会拿到一串 missing。
			const pickedTokens = rows.filter(row => picks[row.token] === true).map(row => row.token);
			const unrevealedPicked = pickedTokens.filter(token => secrets.revealed?.[token] === undefined);
			// 已标误报：判过「这段不是秘密」的段落。收在下面，默认折叠——它是记录，不是待办。
			const ignoredRows = Array.isArray(secrets.ignored) ? secrets.ignored : [];
			const [ignoredOpen, setIgnoredOpen] = react.useState(false);
			const whenText = value => {
				const date = new Date(Number(value));
				return Number.isFinite(date.getTime()) && date.getTime() > 0
					? date.toLocaleString("zh-CN", { hour12: false })
					: "-";
			};
			// 一行怎么算「被点上」：shift ⇒ 从锚点到这一行整段，统一设成锚点那一刻的状态
			// （不是反过来逐条取反——那样选五条会得到交错的一排）；普通点击与 ctrl／cmd 都是单条开关。
			const pickRow = (token, event) => {
				// 一动手就算「看见过了」：刚登记的那条淡底到此撤掉。
				setJustAdded("");
				if (event?.shiftKey === true && anchorAt !== "" && shown.some(row => row.token === anchorAt)) {
					const from = shown.findIndex(row => row.token === anchorAt);
					const to = shown.findIndex(row => row.token === token);
					const [lo, hi] = from <= to ? [from, to] : [to, from];
					if (typeof onPickMany === "function")
						onPickMany(shown.slice(lo, hi + 1).map(row => row.token), picks[anchorAt] === true);
					// 不同宿主对 shift+点击的处理不一，个别还会顺手扩一段文本选区：选完清一次，不留一片蓝底。
					globalThis.getSelection?.()?.removeAllRanges?.();
					return;
				}
				if (typeof onPick === "function")
					onPick(token);
				setAnchorAt(token);
			};
			// 行内的按钮／输入框／开关各有各的事，点它们不算选行。
			const controlOf = target => (typeof target?.closest === "function"
				? target.closest("button,input,label,textarea,select,.dsa-switch") : null);
			// 分类候选＝**单层**：内容类型（检测器名）＋ 用户自己写过的分类名。
			// 组合标签（「邮箱＋已登记明文」）不进候选——那是「同时被几路命中」的结果，不是分类；
			// 「已登记明文」也不进：它说的是这串以前登记过，属于来源，不描述内容长什么样。
			// 把这两样塞进候选，就是在把「是什么」和「怎么被发现的」混成一个字段。
			const LABEL_TYPES = ["邮箱", "手机号", "身份证号", "连接串", "凭据赋值", "设备密码",
				"服务密钥", "私钥", "JWT", "Bearer 令牌", "AWS AccessKey", "高熵令牌"];
			const labelChoices = (() => {
				const seen = [];
				for (const row of rows) {
					const name = typeof row.label === "string" ? row.label.trim() : "";
					// 含「＋」的是命中组合；「已登记明文」「自定义明文」「未分类」都不描述内容类型。
					if (name === "" || name.includes("＋") || name === "已登记明文" || name === "自定义明文")
						continue;
					if (!seen.includes(name))
						seen.push(name);
				}
				for (const one of LABEL_TYPES) {
					if (!seen.includes(one))
						seen.push(one);
				}
				if (addLabel !== "" && addLabel !== "未分类" && !seen.includes(addLabel))
					seen.unshift(addLabel);
				return [...seen.map(one => ({ value: one, label: one })), { value: "__custom__", label: "＋ 自己写一个…" }];
			})();
			// 标签列只画第一段：组合标签（「凭据赋值＋已登记明文」）整串塞进去会被挤断，
			// 读的人只看见前半截，还以为是截断。其余进角标，鼠标放上去看全。
			const splitLabel = text => {
				const parts = String(text ?? "").split("＋").map(one => one.trim()).filter(one => one !== "");
				return { main: parts.length === 0 ? "未分类" : parts[0], rest: parts.slice(1) };
			};
			const labelCell = row => {
				const { main, rest } = splitLabel(row.label);
				return h("span", {
					className: `dsa-secretLabel${main === "未分类" ? " is-none" : ""}`,
					title: rest.length === 0 ? main : `${main}；同时命中 ${rest.join("、")}`,
				}, main,
					rest.length === 0 ? null : h("span", { className: "dsa-secretLabelMore" }, `+${rest.length}`));
			};
			// 一个框两用：打字即筛，够 6 个字符时「＋ 添加」亮起、把这串登记进本机表。
			// 不另起输入框、不另起行——添加入口和筛选入口本来就是同一件事的两个方向。
			const submitAdd = async () => {
				const plain = query.trim();
				if (plain.length < 6) {
					setAddError("至少 6 个字符：太短的串会把正常正文也遮掉");
					return;
				}
				if (typeof onAdd !== "function")
					return;
				// 「未分类」不写进表：它只是「你还没归」，不是一个内容类型。表里留空，显示层再画。
				const picked = (customOpen === true ? customLabel : addLabel).trim();
				const done = await onAdd(plain, picked === "未分类" ? "" : picked);
				if (done?.ok !== true) {
					// 已经在表里、表写不下去都落在这条线上：框不清空，人还能接着改。
					setAddError(String(done?.error ?? "没存进去"));
					return;
				}
				setAddError("");
				setQuery("");
				setPlainHits({ keyword: "", tokens: [] });
				setJustAdded(String(done.token ?? ""));
			};
			// 明细页的头和规则表明细同一形制：返回、图标、标题、计数。
			// 「敏感信息」是卡片里的一张明细，不是一张独立页——没有返回键就走不回上一层的摘要。
			const head = h("div", { className: "dsa-detailHead" },
				onBack === undefined ? null : h("button", {
					type: "button", className: "dsa-back", onClick: onBack,
				}, "‹ 返回"),
				h(PlaneIcon, { plane: "secrets" }),
				h("span", { className: "dsa-detailTitle" }, "敏感信息"),
				h("span", { className: "dsa-detailCount" },
					`${rows.length} 条 · 明文只在本机映射表，查看会记一笔台账`));
			const wrap = body => h("div", { className: "dsa-detail is-embedded" }, head, body);
			if (secrets.status === "loading")
				return wrap(h("div", { className: "dsa-readonly" }, "正在读取敏感信息表…"));
			if (secrets.status === "failed")
				return wrap(h("div", { className: "dsa-warn" }, `读不到敏感信息表：${secrets.error}`));
			// 三块分开摆：筛选行与操作条都在滚动区**外面**——表长到要滚的时候，
			// 「删除选中」「清空」仍然贴在原地，不用翻到表底去够。
			// 工具条一行：输入框 · 分类 · ＋ 添加 · 计数。分类的位置与形制跟命令安全那张
			// 表的「新规则默认」一致——同一个按钮管「新加的那条按什么算」。
			const canAdd = query.trim().length >= 6;
			const pickBar = h("div", { className: "dsa-secretPicks" },
				h("input", {
					type: "text", className: "dsa-secretSearch", value: query,
					placeholder: "搜标签、来源、字数或明文；要登记新明文就写进来，够 6 个字符后点添加",
					onChange: event => {
						const next = String(event?.target?.value ?? "");
						setQuery(next);
						setAddError("");
						setJustAdded("");
						askPlain(next);
					},
				}),
				customOpen === true
					? h("input", {
						type: "text", className: "dsa-secretLabelInput", value: customLabel,
						placeholder: "分类名",
						onChange: event => setCustomLabel(String(event?.target?.value ?? "")),
						onBlur: () => {
							const named = customLabel.trim().slice(0, 40);
							if (named !== "")
								setAddLabel(named);
							setCustomOpen(false);
						},
					})
					// 分类不做成动作胶囊：那套组件的形制按「动作档位」分实线／虚线，
					// 分类名不在档位表里就落进「不表态」那一档，画出来是虚线空胶囊——
					// 看着像没填完的控件。这里改成普通选择器：同高同圆角、实线、左侧小标题。
					: h("span", { className: "dsa-catCell" },
						h("button", {
							type: "button",
							className: `dsa-cat${labelOpen === true ? " is-open" : ""}`,
							title: "这条明文登记进哪一类",
							"aria-haspopup": "listbox", "aria-expanded": labelOpen === true,
							onClick: () => setLabelOpen(labelOpen !== true),
						},
							h("span", { className: "dsa-catKey" }, "分类"),
							h("span", { className: `dsa-catVal${addLabel === "未分类" ? " is-none" : ""}` }, addLabel),
							h("span", { className: "dsa-catCaret", "aria-hidden": "true" }, labelOpen === true ? "▴" : "▾")),
						labelOpen !== true ? null : h("span", { className: "dsa-catMenu", role: "listbox" },
							...labelChoices.map(item => h("button", {
								key: item.value, type: "button", role: "option",
								"aria-selected": item.value === addLabel,
								className: `dsa-catItem${item.value === addLabel ? " is-current" : ""}`,
								onClick: () => {
									setLabelOpen(false);
									if (item.value === "__custom__") {
										setCustomLabel(addLabel === "未分类" ? "" : addLabel);
										setCustomOpen(true);
										return;
									}
									setAddLabel(item.value);
									setCustomOpen(false);
								},
							},
								h("span", { className: "dsa-catName" }, item.label),
								item.value === addLabel ? h("span", { className: "dsa-catCheck" }, "✓") : null)))),
				h(Button, {
					variant: "ghost", size: "sm", disabled: !canAdd,
					title: canAdd
						? `把框里这 ${query.trim().length} 个字符登记进本机表`
						: "至少 6 个字符才能登记",
					onClick: submitAdd,
				}, "＋ 添加"),
				h("span", { className: "dsa-secretMeta" },
					(shown.length === rows.length
						? `${rows.length} 条`
						: `筛出 ${shown.length}/${rows.length} 条`)
					+ (plainHitCount > 0 ? ` · 其中 ${plainHitCount} 条按明文命中` : "")),
				addError === "" ? null : h("span", { className: "dsa-secretAddError" }, addError));
			const listBody = rows.length === 0
				? h("div", { className: "dsa-readonly" }, "还没有占位符——脱敏过一次，或把明文写进上面的框、够 6 个字符后点添加，才会有。")
				: (shown.length === 0
					? h("div", { className: "dsa-readonly" }, `没有匹配「${query.trim()}」的条目`)
					: shown.map(row => h("div", {
						key: row.token,
						className: `dsa-item dsa-secret${picks[row.token] === true ? " is-picked" : ""}`
							+ `${justAdded !== "" && row.token === justAdded ? " is-just-added" : ""}`,
						// 整行可点＝选中这一条（再点取消）；按住 shift 点另一行整段选。
						onClick: event => {
							if (controlOf(event?.target) != null)
								return;
							pickRow(row.token, event);
						},
						// shift+点击在浏览器里会先扩展文本选区：整段被涂蓝，和行高亮叠在一起，看着像选了半页字。
						// 在这一步就掐掉；落点是输入框时不动（框里 shift 选字是正当操作）。
						onMouseDown: event => {
							if (event?.shiftKey !== true)
								return;
							const node = event?.target;
							if (typeof node?.closest === "function" && node.closest("input,textarea,select") != null)
								return;
							event.preventDefault();
						},
					},
						h("code", { className: "dsa-secretToken" }, row.token),
						labelCell(row),
						h("span", { className: "dsa-secretPlain" },
							secrets.revealed[row.token] ?? `${row.head}····（${row.chars} 字）`),
						h("span", { className: "dsa-secretMeta" },
							`${row.hits} 次 · 出处 ${row.source || "—"}`),
						h("button", {
							type: "button", className: "dsa-iconBtn",
							title: secrets.revealed[row.token] === undefined ? "显示这一条完整明文（会记一笔台账）" : "收起明文",
							onClick: () => (secrets.revealed[row.token] === undefined
								? onReveal(row.token) : onHide(row.token)),
						}, secrets.revealed[row.token] === undefined ? "显示" : "收起"),
						// 误报＝这段不是秘密：从表里清掉，并且以后不再遮、不再生成条目。
						// 与 ✕ 分开是必须的——✕ 只扔映射，下次再出现照样遮、照样生成一条新的。
						h("button", {
							type: "button", className: "dsa-iconBtn is-false",
							title: "标为误检测：这段不是秘密，以后不再遮、也不再生成条目",
							onClick: () => onMarkFalse([row.token]),
						}, "误报"),
						// 开关比「回写开／回写关」这种三个字更像控件，也不会被挤成竖排。
						h("span", {
							className: "dsa-secretRestore",
							title: row.restore ? "问到你时可以把这条换成真值，点开关关掉" : "这条不问也不还原，点开关打开",
						},
							h("span", { className: "dsa-secretRestoreLabel" }, "允许还原"),
							h(Toggle, {
								id: `frame-secret-restore-${row.token}`,
								checked: row.restore === true,
								onChange: value => onRestore(row.token, value),
							})),
						h("button", {
							type: "button", className: "dsa-iconBtn is-danger", title: "删掉这条映射（占位符从此换不回明文）",
							onClick: () => onRemove(row.token),
						}, "✕"))));
			const foot = rows.length === 0 ? null : h("div", { className: "dsa-secretFoot" },
					confirmFalse
						? h(react.Fragment, null,
							h("span", { className: "dsa-status" }, `把这 ${pickedCount} 条标为误检测？以后不再遮这几段，模型会看到原文。`),
							h(Button, { variant: "primary", size: "sm", onClick: () => onMarkFalse(pickedTokens) }, "确认标为误报"),
							h(Button, { variant: "ghost", size: "sm", onClick: () => onConfirmFalse(false) }, "取消"))
						: (confirmRemove
							? h(react.Fragment, null,
								h("span", { className: "dsa-status" }, `删掉选中的 ${pickedCount} 条映射？删了换不回明文。`),
								h(Button, { variant: "primary", size: "sm", onClick: onRemovePicked }, "确认删除"),
								h(Button, { variant: "ghost", size: "sm", onClick: () => onConfirmRemove(false) }, "取消"))
							: (confirmClear
							? h(react.Fragment, null,
								h("span", { className: "dsa-status" }, "清空后所有占位符都换不回明文，确定？"),
								h(Button, { variant: "primary", size: "sm", onClick: onClear }, "确认清空"),
								h(Button, { variant: "ghost", size: "sm", onClick: () => onConfirmClear(false) }, "取消"))
							: h(react.Fragment, null,
								h("span", { className: "dsa-status" },
									// 筛选外的已选必须报出来：不报，人会以为刚选的那几条被筛掉了。
									pickedCount === 0
										? ""
										: (offscreenPicked > 0
											? `${pickedCount} 条已选（其中 ${offscreenPicked} 条在当前筛选外）`
											: `${pickedCount} 条已选`)),
								pickedCount === 0 ? null : h(Button, {
									variant: "ghost", size: "sm",
									// 一颗按钮两种用途：还有没摊开的就摊开，全摊开了就收起。
									// 跟行内那颗「显示／收起」同一个规矩，不让人为收起再逐条点。
									onClick: () => (unrevealedPicked.length > 0
										? onRevealMany?.(unrevealedPicked)
										: pickedTokens.forEach(token => onHide(token))),
								}, unrevealedPicked.length > 0
									? `显示所选明文（${unrevealedPicked.length} 条）`
									: `收起所选明文（${pickedCount} 条）`),
								pickedCount === 0 ? null : h(Button, {
									variant: "ghost", size: "sm",
									// 批量标误报：误报往往成族出现（同一份夹具、同一份文档），
									// 一条条点等于把「批量删」那件事再做一遍。
									onClick: () => onConfirmFalse(true),
								}, `标为误报（${pickedCount} 条）`),
								pickedCount === 0 ? null : h(Button, {
									variant: "ghost", size: "sm",
									onClick: () => onConfirmRemove(true),
								}, `删除选中（${pickedCount} 条）`),
								// 全选只作用于**当前看得见的**那几行：筛选着的时候点它，
								// 不能把筛掉的也一起选上——那是最容易误删的一条路。
								shown.length === 0 ? null : h(Button, {
									variant: "ghost", size: "sm",
									onClick: () => onPickMany(shownTokens, !allPicked),
								}, allPicked ? `取消全选（${shown.length} 条）` : `全选可见（${shown.length} 条）`),
								pickedCount === 0 ? null : h(Button, {
									variant: "ghost", size: "sm",
									onClick: () => {
										onPickMany(Object.keys(picks), false);
										setAnchorAt("");
									},
								}, "取消选择"),
								h(Button, { variant: "ghost", size: "sm", onClick: () => onConfirmClear(true) }, "清空映射表")))));
			// 已标误报：判过「这段不是秘密」的段落。默认折叠——它是记录，不是待办；
			// 但必须看得见、能撤回，否则「误报」就成了一次性丢掉的黑洞。
			const ignoredBlock = ignoredRows.length === 0 ? null : h("div", { className: "dsa-secretIgnored" },
				h("button", {
					type: "button",
					className: `dsa-secretIgnoredHead${ignoredOpen === true ? " is-open" : ""}`,
					title: "判过不是秘密的段落：以后不再遮、也不再生成条目；撤回后照旧遮。",
					onClick: () => setIgnoredOpen(ignoredOpen !== true),
				},
					h("span", null, `已标误报（${ignoredRows.length}）`),
					h("span", { className: "dsa-secretIgnoredHint" }, ignoredOpen === true ? "收起" : "展开")),
				ignoredOpen !== true ? null : h("div", { className: "dsa-secretIgnoredList" },
					ignoredRows.map(row => h("div", { key: row.token, className: "dsa-item dsa-secretIgnoredRow" },
						h("code", { className: "dsa-secretToken" }, row.token),
						h("span", { className: "dsa-secretPlain" },
							secrets.revealed[row.token] ?? `${Number(row.chars) || 0} 字`),
						h("span", { className: "dsa-secretMeta" },
							`${row.label || row.detector || "未分类"} · ${whenText(row.at)} 标为误报`),
						// 误报也会标错：留了原文就能点开复核，走活条目同一条 reveal 通道（同一笔台账）。
						row.hasPlain !== true ? null : h("button", {
							type: "button", className: "dsa-iconBtn",
							title: secrets.revealed[row.token] === undefined ? "显示这条误报的原文（会记一笔台账）" : "收起原文",
							onClick: () => (secrets.revealed[row.token] === undefined
								? onReveal(row.token) : onHide(row.token)),
						}, secrets.revealed[row.token] === undefined ? "显示" : "收起"),
						h("button", {
							type: "button", className: "dsa-iconBtn",
							title: "撤回这条误报：这段以后照旧遮、照旧生成条目",
							onClick: () => onUnmarkFalse(row.token),
						}, "撤回")))));
			return wrap(h(react.Fragment, null, pickBar, h("div", { className: "dsa-secretList" }, listBody), foot, ignoredBlock));
		}

		// `embedded`：会话头的「审计」标签复用这一套卡片，但不要页面级那套东西——
		// 那里没有「导出整本台账」「清空」「按时间挑范围」的位置，也不该分页（一次读本会话全部）。
		// 只留搜索框与刷新，其余照旧，两处渲染的卡片因此是同一份代码，不会各自漂。
		function AuditCenter({ audit, filters, onFilter, onRefresh, onExport, onClear, confirmClear, onConfirmClear, clearing, toolRows, commandRows, embedded, onOpenSettings, emptyText, sessionOptions, selectedSession }) {
			// 哪几张卡的「命令结果」被点开了。状态按卡片键存在这一层：卡片是 map 出来的，
			// 展开态挂在这里才不会被下一张卡借走（也不用为每张卡造一个组件）。
			const [openResults, setOpenResults] = react.useState({});
			const toggleResult = key => setOpenResults(previous => ({ ...previous, [key]: previous[key] !== true }));
			// 哪几张卡的命令正文被点开成「全文」。与「命令结果」分开存：两个展开互不牵连，
			// 共用一个表会变成「点全文顺手把命令结果也摊开」。
			const [openCmds, setOpenCmds] = react.useState({});
			const toggleCmd = key => setOpenCmds(previous => ({ ...previous, [key]: previous[key] !== true }));
			// 会话标签的「主会话」下拉：选项由本会话落账里的 originSessionId 派生，空串＝根会话。
			// 设置页的审计中心不传这两项，走原来的单行筛选，不受影响。
			const childOptions = Array.isArray(sessionOptions) ? sessionOptions : [];
			const activeSession = typeof selectedSession === "string" ? selectedSession : "";
			// 「复制」只改这一颗按钮的字，不给整页加提示条：编号就在卡上，复制完还要接着看别的。
			const [copiedCall, setCopiedCall] = react.useState("");
			// 「主会话」用自己的菜单，不用原生 select：原生那只又像选项卡又贴着搜索框，
			// 与这套卡片的按钮语汇不合。点开才是菜单，触发按钮固定右对齐。
			const [sessionMenuOpen, setSessionMenuOpen] = react.useState(false);
			const copyCallId = async (key, text) => {
				let copied = false;
				try {
					const clipboard = globalThis.navigator?.clipboard;
					if (typeof clipboard?.writeText !== "function")
						throw new Error("clipboard unavailable");
					await clipboard.writeText(text);
					copied = true;
				}
				catch {
					try {
						const area = document.createElement("textarea");
						area.value = text;
						area.setAttribute("readonly", "");
						area.setAttribute("style", "position:fixed;opacity:0");
						document.body.appendChild(area);
						try {
							area.select();
							copied = document.execCommand("copy") !== false;
						}
						finally {
							area.remove();
						}
					}
					catch {}
				}
				if (copied !== true)
					return;
				setCopiedCall(key);
				setTimeout(() => setCopiedCall(previous => previous === key ? "" : previous), 1500);
			};
			// 「给它定个规则」的展开态与落盘结果，同样按卡片键存在这一层。
			// 每个工具只挂最新一条日志：写在卡上的是「这个工具以后怎么对待」，不是「这一次怎么办」。
			const STRANGER_ROW = "认不出操作类型的工具";
			const RULE_TIERS = [
				{ value: "release", label: "允许" },
				{ value: "ai", label: "交 AI" },
				{ value: "deny", label: "拒绝" },
			];
			const TIER_WORD = { release: "允许", ai: "交 AI", ask: "人工", deny: "拒绝" };
			const [ruleCards, setRuleCards] = react.useState({});
			const ruleStateOf = key => ruleCards[key] ?? {};
			const toggleRule = key => setRuleCards(previous => ({
				...previous,
				[key]: { ...(previous[key] ?? {}), open: (previous[key]?.open ?? false) !== true, action: previous[key]?.action ?? "release", error: "" },
			}));
			const pickTier = (key, action) => setRuleCards(previous => ({
				...previous, [key]: { ...(previous[key] ?? {}), action, error: "" },
			}));
			const closeRule = key => setRuleCards(previous => ({
				...previous, [key]: { ...(previous[key] ?? {}), open: false, error: "" },
			}));
			const submitRule = async (key, toolName, action) => {
				setRuleCards(previous => ({ ...previous, [key]: { ...(previous[key] ?? {}), busy: true, error: "" } }));
				try {
					const response = await fetch(TOOL_RULE_ROUTE, {
						method: "POST",
						credentials: "same-origin",
						cache: "no-store",
						headers: { "content-type": "application/json" },
						body: JSON.stringify({ toolName, action }),
					});
					const body = await response.json().catch(() => ({}));
					if (!response.ok || body.ok !== true)
						throw new Error(body.error || `HTTP ${response.status}`);
					// 落盘成功才把卡片改成「已加规则」：没写进去就报错，不假装成功。
					setRuleCards(previous => ({
						...previous,
						[key]: { open: false, busy: false, error: "", saved: { action, created: body.created === true } },
					}));
				}
				catch (cause) {
					setRuleCards(previous => ({
						...previous,
						[key]: { ...(previous[key] ?? {}), busy: false, open: true, error: String(cause?.message ?? cause) },
					}));
				}
			};
			// 脚本那一档：同一套「落盘成功才改卡片」的纪律。写成一行命令规则（档＝允许），
			// 带上这次批过的内容；写入失败就把面板留在原地并报原因，不假装成功。
			const submitScript = async (key, payload) => {
				setRuleCards(previous => ({ ...previous, [key]: { ...(previous[key] ?? {}), busy: true, error: "" } }));
				try {
					const response = await fetch(SCRIPT_RULE_ROUTE, {
						method: "POST",
						credentials: "same-origin",
						cache: "no-store",
						headers: { "content-type": "application/json" },
						body: JSON.stringify({ match: payload.match, action: "release", bind: payload.bind }),
					});
					const body = await response.json().catch(() => ({}));
					if (!response.ok || body.ok !== true)
						throw new Error(body.error || `HTTP ${response.status}`);
					setRuleCards(previous => ({
						...previous,
						[key]: { open: false, busy: false, error: "", saved: { action: "release", created: body.created === true } },
					}));
				}
				catch (cause) {
					setRuleCards(previous => ({
						...previous,
						[key]: { ...(previous[key] ?? {}), busy: false, open: true, error: String(cause?.message ?? cause) },
					}));
				}
			};
			const status = audit?.status ?? "loading";
			const entries = Array.isArray(audit?.entries) ? audit.entries : [];
			const chain = audit?.chain;
			const when = value => {
				const date = new Date(Number(value));
				return Number.isFinite(date.getTime()) && date.getTime() > 0
					? date.toLocaleString("zh-CN", { hour12: false })
					: "-";
			};
			// 条数是第二段请求补的：还没回来就是 null，那几格写「统计中」——
			// 不拿 0 顶上，否则「共 0 条」会先闪一下再跳成真数。
			const counting = audit?.matched === null || audit?.matched === undefined;
			const total = counting ? null : audit.total;
			const matched = counting ? null : audit.matched;
			const offset = filters.offset || 0;
			const pageEnd = counting ? offset + entries.length : Math.min(offset + 50, matched);
			// 每个陌生工具只给最新那一条日志挂入口：同一工具在一屏里出现几十次，
			// 每条都挂一颗「放行」纯属噪音，点哪条效果还都一样。
			const strangerLatest = new Map();
			for (const entry of entries) {
				const toolName = String(entry?.toolName ?? "").trim();
				if (toolName === "" || String(entry?.rule ?? "").includes("认不出操作类型的工具") === false) continue;
				const at = Number(entry?.sequence ?? entry?.timestamp ?? 0);
				if (strangerLatest.has(toolName) !== true || at > strangerLatest.get(toolName))
					strangerLatest.set(toolName, at);
			}
			// 同一脚本在一屏里只给最新那条日志挂入口：理由同上——每张卡都挂一颗，
			// 点哪条效果都一样，只是噪音。
			const scriptLatest = new Map();
			for (const entry of entries) {
				const path = String(entry?.scriptProvenance?.path ?? "");
				if (path === "") continue;
				const at = Number(entry?.sequence ?? entry?.timestamp ?? 0);
				if (scriptLatest.has(path) !== true || at > scriptLatest.get(path))
					scriptLatest.set(path, at);
			}
			// 工具规则表里已经有这个工具的用户行 ⇒ 按钮是「修改」而不是「放行」。
			// 返回整行而不是 bool：悬浮文案要说出现在是哪个档，不能只说「改一下」。
			const toolRowOf = toolName => (Array.isArray(toolRows) ? toolRows : []).find(row =>
				row !== null && typeof row === "object"
				&& String(row.preset ?? "") === "" && String(row.match ?? "").trim() === toolName
				&& row.enabled !== false);
			// 命令表里有没有这一行：有 ⇒ 按钮是「修改」，没有才是「放行」。
			// 不看 enabled：停用的行也算「有」，点下去是把它改回生效，而不是再造一条重名行。
			const commandRowOf = matchText => (Array.isArray(commandRows) ? commandRows : []).find(row =>
				row !== null && typeof row === "object"
				&& String(row.preset ?? "") === "" && String(row.match ?? "").trim() === String(matchText ?? "").trim());

			const tone = entry => {
				// 宿主组合点回 `allow`（小写、host 层的 kind）也是真放行：给它和「已放行」同一副绿底，
				// 别让它掉进默认灰底被读成「没判定」。胶囊文案仍是宿主原样返回的 `allow`，
				// 不冒充本插件的「已放行」——颜色归颜色，判定归属归归属。
				if (entry.decision === "allowed" || entry.decision === "approved" || entry.decision === "allow") return "t-allow";
				// 拒绝与「没答成」都是非放行，同一色；只有真放行是绿。
				if (["blocked", "rejected", "failed", "cancelled", "unavailable"].includes(entry.decision)) return "t-deny";
				if (entry.decision === "ask") return "t-ask";
				return "t-silent";
			};
			// 一次调用在账本里是好几行（命中→判定→答复→结果），原样铺开就是密麻一屏。
			// 列表按 toolCallId 折成一张卡：原始台账与导出不动，只是页面按命令看。
			const groupEntries = list => {
				const groups = [];
				const at = new Map();
				for (const entry of Array.isArray(list) ? list : []) {
					if (entry === null || entry === undefined)
						continue;
					const key = entry.toolCallId ?? entry.actionHash;
					if (key === undefined || key === null) {
						groups.push([entry]);
						continue;
					}
					const found = at.get(key);
					if (found !== undefined) {
						groups[found].push(entry);
						continue;
					}
					at.set(key, groups.length);
					groups.push([entry]);
				}
				return groups;
			};
			const DECISION_RANK = { blocked: 5, ask: 4, allowed: 3, failed: 2, info: 1 };
			const headOf = group => group.reduce((best, item) =>
				(DECISION_RANK[item.decision] ?? 0) > (DECISION_RANK[best.decision] ?? 0) ? item : best, group[0]);
			// 「转人工」之后又沿用了人工回执放行：这次调用的实际结局是放行，卡头徽标跟着结局走。
			// 只认 approval.receipt 这一种；真转人工的组没有它，仍按最严行显示。
			const badgeOf = (group, head) => head.decision !== "ask" ? head
				: group.find(entry => entry.eventType === "approval.receipt" && entry.decision === "allowed") ?? head;
			// 台账里存的是命令原文。工具调用形如「compress {"content":"…"}」：参数一长就是七百字、
			// 而里面的换行是字面的 `\n` 两个字符，照原样铺开就是一坨，读不出哪句是命令、哪句是正文。
			// 显示层做三件事，台账与导出仍逐字是原文：
			// ① 工具名在详情条单列一格（带「工具」二字，参数再长也认得出是什么在跑）；
			// ② JSON 参数里的 `\n` 还原成真换行——只认「像 JSON」的文本，真命令里的 `sed 's/\n//'` 不动；
			// ③ 正文封顶两行，超出才给「全文」，点开在块内滚动。
			const JSON_KEY = /"[^"\n]{1,40}"\s*:/;
			const cmdBodyOf = text => {
				const raw = String(text ?? "");
				return (raw.includes("\\n") && JSON_KEY.test(raw)) ? raw.replace(/\\r\\n|\\n|\\r/g, "\n") : raw;
			};
			// 工具名优先取台账字段（`bash`、`compress`）；老记录没有这个字段时，只在「像工具调用」
			// 的文本上取第一个词——把 `grep -rn x .` 拆成「grep ｜ -rn x .」是拿结构办坏事。
			const cmdToolOf = (entry, body) => {
				const named = String(entry.toolName ?? "").trim();
				if (named !== "")
					return named;
				if (JSON_KEY.test(body) === false)
					return "";
				const first = body.split(/[\s(]/)[0] ?? "";
				return first !== "" && first.length <= 24 ? first : "";
			};
			// 封顶两行是否够：换行数或长度任一超了就给「全文」入口（约 226 字是两行的量）。
			const cmdLongOf = body => body.split("\n").length > 2 || body.length > 200;
			// 四个筛选项只定义一次：会话标签排成第二行，设置页的审计中心照旧并在同一行。
			// 两处共用 RANGE/DECISION/LAYER/CATEGORY 常量，不会各写一版然后漂掉。
			const filterControls = prefix => [
				h(SegmentedControl, {
					id: `${prefix}-range`, value: filters.range, label: "", options: RANGE_OPTIONS,
					onChange: value => onFilter({ range: value }),
				}),
				h("select", {
					className: "dsa-filterSelect", value: filters.decision, "aria-label": "处置",
					onChange: event => onFilter({ decision: event.target.value }),
				}, ...DECISION_OPTIONS.map(item => h("option", { key: item.value, value: item.value }, item.label))),
				h("select", {
					className: "dsa-filterSelect", value: filters.layer, "aria-label": "判定阶段",
					onChange: event => onFilter({ layer: event.target.value }),
				}, ...LAYER_OPTIONS.map(item => h("option", { key: item.value, value: item.value }, item.label))),
				h("select", {
					className: "dsa-filterSelect", value: filters.category, "aria-label": "事件类型",
					onChange: event => onFilter({ category: event.target.value }),
				}, ...CATEGORY_OPTIONS.map(item => h("option", { key: item.value, value: item.value }, item.label))),
			];
			const searchControl = h(Input, {
				// 会话标签里搜索框定宽有上限，不右拉贴住「主会话」下拉；审计中心里仍按定宽。
				style: embedded === true ? { flex: "1 1 260px", maxWidth: 520 } : { width: 220 },
				value: filters.q, placeholder: "搜索动作 / 工具 / 规则 / id",
				onChange: event => onFilter({ q: event.target.value }),
			});
			const toggleControl = embedded === true ? null : h("span", { className: "dsa-toggles" },
				[["hideBoot", "frame-audit-hide-boot", "隐藏启动记录", "开＝这一类不显示（默认开）；按事件类型筛选时照常显示"],
					["hideConfig", "frame-audit-hide-config", "隐藏配置变更", "开＝这一类不显示（默认开）；按事件类型筛选时照常显示"],
					["hideHuman", "frame-audit-hide-human", "隐藏人工答复", "你亲手答的那一行：同意还是拒绝（默认显示）"]].map(([key, id, label, hint]) =>
					h("label", { key: id, className: "dsa-toggle", title: hint },
						h(Switch, {
							id, checked: filters[key] !== false, label: "",
							onChange: value => onFilter({ [key]: value }),
						}),
						h("span", { className: "dsa-toggleText" }, label))));
			// 「主会话」第一行最右；点开的菜单里第一项是复位，其余才是子代理。
			// 菜单项用普通按钮而不是 select option：一列名字按卡片语汇排，一眼能扫。
			const pickSession = id => {
				setSessionMenuOpen(false);
				onFilter({ sessionId: id });
			};
			const sessionControl = h("div", { className: "dsa-sessionPicker" },
				// 不用宿主 Button 的 ghost 变体：实机它就是一行纯文字，跟预览的胶囊对不上。
				// 这里把边框／圆角／底色写死在自己的类上，跟「刷新／设置」同一套可见样式。
				h("button", {
					type: "button", className: "dsa-sessionTrigger", "aria-label": "主会话",
					title: "切换本会话下的子代理审计",
					onClick: () => setSessionMenuOpen(open => open !== true),
				}, activeSession === "" ? "主会话" : (childOptions.find(item => item.id === activeSession)?.label ?? activeSession),
					h("span", { className: "dsa-sessionCaret" }, "▾")),
				sessionMenuOpen === true ? h("div", { className: "dsa-sessionMenu", role: "menu" },
					h("button", {
						type: "button", key: "root", role: "menuitem",
						className: "dsa-sessionItem" + (activeSession === "" ? " on" : ""),
						onClick: () => pickSession(""),
					}, "主会话", h("span", { className: "dsa-sessionCount" },
						counting ? "统计中" : `${matched ?? 0} 条`)),
					...childOptions.map(item => h("button", {
						type: "button", key: item.id, role: "menuitem", title: item.id,
						className: "dsa-sessionItem" + (activeSession === item.id ? " on" : ""),
						onClick: () => pickSession(item.id),
					}, item.label)),
					childOptions.length === 0 ? h("div", { className: "dsa-sessionEmpty" }, "暂无子代理记录") : null) : null);
			return h("div", { className: "dsa-audit" },
				h("div", { className: "dsa-auditHead" },
					h("span", { className: "dsa-auditTitle" },
						"判定记录",
						// 会话标签里标题旁就是本会话的条数；写全量会让人以为这个会话有那么多。
						// 条数还在算（第二段请求没回）就先写「统计中」，不占着列表等它。
						h("span", { className: "dsa-sectionCount" },
							counting ? "统计中" : String(embedded === true ? matched : total))),
					h("span", { className: "dsa-auditBtns" },
						h(Button, { variant: "ghost", size: "sm", onClick: onRefresh, disabled: status === "loading" },
							status === "loading" ? "读取中…" : "刷新"),
						// 「设置」只给会话标签：审计中心本身就长在设置页里，再摆一个跳设置的按钮是绕圈。
						embedded === true ? h(Button, {
							variant: "ghost", size: "sm", onClick: onOpenSettings,
							title: "打开自动审批框架设置",
						}, "设置") : null,
						embedded === true ? null : h(Button, { variant: "ghost", size: "sm", onClick: () => onExport("jsonl") }, "导出 JSONL"),
						embedded === true ? null : h(Button, { variant: "ghost", size: "sm", onClick: () => onExport("md") }, "导出 Markdown"),
						embedded === true ? null : (confirmClear
							? h(Button, { variant: "ghost", size: "sm", onClick: onClear, disabled: clearing }, clearing ? "清空中…" : "确认清空")
							: h(Button, { variant: "ghost", size: "sm", onClick: () => onConfirmClear(true) }, "清空")))),
				h("div", { className: "dsa-auditBar" + (embedded === true ? " dsa-auditBarStacked" : "") },
					embedded === true
						? h(react.Fragment, null,
							// 上行：搜索框在左，固定尺寸；「主会话」下拉在右。
							h("div", { className: "dsa-auditBarRow" }, searchControl, sessionControl),
							// 下行：审计中心那四项原样搬来，选项也共用同一批常量。
							h("div", { className: "dsa-auditBarRow" }, ...filterControls("frame-conv-audit")))
						: h(react.Fragment, null, ...filterControls("frame-audit"), searchControl, toggleControl)),
				h("div", { className: "dsa-summaryBand" },
					status === "failed"
						? `读不到审计：${audit?.error || "宿主未提供审计接口"}`
						// 会话标签里「共 N 条」指的是全机，不是本会话：不写清就会被读成
						// 「这个会话有 344 条，只显示了 129 条」。
						: (embedded === true
							? (counting
								? `本会话 统计中 · 全机共 统计中 · ${audit?.segments ?? 0} 段`
								: `本会话 ${matched} 条 · 全机共 ${total} 条审批 · ${audit?.segments ?? 0} 段`)
							: (counting
								? `匹配 统计中 / 共 统计中 条审批 · ${audit?.segments ?? 0} 段`
								: `匹配 ${matched} / 共 ${total} 条审批 · ${audit?.segments ?? 0} 段`)) +
							(chain ? ` · ${chain.ok === true ? "哈希链校验通过" : `链在第 ${chain.brokenAt ?? "?"} 处断了`}` : "")),
				status === "failed"
					? h("div", { className: "dsa-emptyList" }, "检查宿主的 audit 路由是否已挂载（connection.fetch），或重启 DSH 后再看。")
					: entries.length === 0
						? h("div", { className: "dsa-emptyList" }, status === "loading" ? "正在读取…" : (emptyText ?? "没有符合条件的记录。"))
						: h("div", { className: "dsa-entries" },
							...groupEntries(entries).map(group => {
								const head = headOf(group);
								const badge = badgeOf(group, head);
								// 子行读它自己的 message；没有 message 的记录（AI 档命中那行）读 rule——
								// 规则文案自带整句，「命中哪条、给了什么结果」靠它说，不必再补一句解释。
								const subTextOf = entry => String(entry.message ?? entry.rule ?? "");
								// 子行按时间正序读（命中→答复→结果），与卡头的判定拼成一条线。
								const rest = group
									.filter(entry => entry !== head && subTextOf(entry) !== "")
									.filter(entry => subTextOf(entry) !== String(head.message ?? ""))
									.sort((left, right) => (left.sequence ?? 0) - (right.sequence ?? 0));
								// 工具输出（tool.result）不进子行正文：它落成卡片右下角的「命令结果」按钮，
								// 点开才展开。一屏几十张卡，正文摊开就看不见判定。失败的那份也是这次调用的返回
								// （报错原文同样是结果），一并收进同一个按钮，只在按钮底色上标红——文案与成功时一致，不另起一行摊进正文。
								const results = rest.filter(entry => entry.eventType === "tool.result");
								const resultFailed = results.some(entry => entry.decision === "failed");
								const spoke = rest.filter(entry => results.includes(entry) === false);
								const resultText = results.map(entry => String(entry.message ?? "")).filter(Boolean).join("\n");
								// 卡片下半段：判定过程子行（左）＋命令结果按钮（右）。按钮不进正文流，
								// 它跟在最后一条子行右边——和 allow 那行同一水平线，这就是「集成到最后一行」。
								const resultKey = head.id ?? `${head.sequence}-${head.timestamp}`;
								// 编号可能只挂在同组的命中行上；卡头取组里第一个非空值，不按某一行写死。
								const callId = group.map(entry => String(entry?.toolCallId ?? "")).find(value => value !== "") ?? "";
								const callChip = callId === "" ? null : h("span", {
									key: "call",
									className: "dsa-entryCall" + (copiedCall === resultKey ? " is-done" : ""),
								},
									h("span", { className: "dsa-callKey" }, "id:"),
									h("span", { className: "dsa-callId", title: callId }, callId),
									h("button", {
										type: "button", className: "dsa-callCopy",
										onClick: () => void copyCallId(resultKey, callId),
									}, copiedCall === resultKey ? "已复制" : "复制"));
								// 转人工卡先看 AI 说了什么，再看框架为什么没自动放行；原因直接读台账。
								// 这一段提前到这里：脚本那颗按钮要靠它判「是不是被脚本正文那道门压回来的」。
								const blockers = badge.decision !== "ask" ? [] : (() => {
									if (Array.isArray(head.releaseBlockers) && head.releaseBlockers.length > 0)
										return head.releaseBlockers;
									return group.find(entry => Array.isArray(entry?.releaseBlockers) && entry.releaseBlockers.length > 0)
										?.releaseBlockers ?? [];
								})();
								// ── 脚本这一档 ────────────────────────────────────────────────
								// 这次跑的是脚本文件（台账带 scriptProvenance＝路径＋当时内容 hash），而框架
								// 因为「脚本正文没送审」把它压回人工——这正是命令表里一行「允许」能解的那个点。
								// 入口与工具那颗同位置、同面板：点开选「参数随便带」还是「只这一条」。
								const scriptEntry = [head, ...group].find(item => String(item?.scriptProvenance?.path ?? "") !== "");
								const scriptPathText = String(scriptEntry?.scriptProvenance?.path ?? "");
								const scriptName = scriptPathText === "" ? "" : scriptPathText.split(/[\\/]/).pop();
								const scriptHashNow = String(scriptEntry?.scriptProvenance?.hash ?? "");
								const scriptSeq = Number(scriptEntry?.sequence ?? scriptEntry?.timestamp ?? 0);
								const scriptGate = scriptName !== "" && scriptHashNow !== ""
									&& scriptLatest.get(scriptPathText) === scriptSeq
									&& blockers.some(item => String(item?.id ?? "") === "interpreter")
									? scriptName : "";
								// 「参数随便带」＝命令前缀取到脚本文件那一段为止：`python x.py --env prod`
								// 存成 `python x.py`，`./build.bat test` 存成 `build.bat`。参数多带少带都命中。
								// 前缀由后端按「承载脚本的那一段」算好放进 scriptProvenance.match——
								// 整条命令串里还有 `cd … && VAR=1`，从这里切会把它们带进规则行，比不中任何一段。
								const scriptCmdText = head?.commandPreview ? cmdBodyOf(head.commandPreview) : "";
								const scriptMatch = String(scriptEntry?.scriptProvenance?.match ?? "");
								// 「完整命令」这一档要写的原文：后端给的是**承载脚本那一段**（`build.bat test`），
								// 不是整条命令行（那串里还有 cd 与管道，命令表按段比，写进去永远不中）。
								const scriptExact = String(scriptEntry?.scriptProvenance?.exact ?? "").trim()
									|| scriptCmdText.trim();
								const scriptPrefix = scriptMatch !== "" ? scriptMatch : (() => {
									const words = scriptCmdText.trim().split(/\s+/).filter(Boolean);
									const at = scriptName === "" ? -1 : words.findIndex(word => word.split(/[\\/]/).pop() === scriptName);
									const cut = at >= 0 ? words.slice(0, at + 1) : words;
									return cut.join(" ").replace(/^\.\//, "");
								})();
								const scriptKey = `${resultKey}-script`;
								const scriptState = ruleStateOf(scriptKey);
								const scriptRow = scriptGate === "" ? undefined : commandRowOf(scriptPrefix);
								const scriptButton = scriptGate === "" || scriptPrefix === "" ? null : (scriptState.saved !== undefined
									? h("span", { className: "dsa-ruleSaved" }, `${scriptState.saved.created === true ? "已添加" : "已修改"}：${scriptGate}`)
									: h("button", {
										type: "button", className: "dsa-ruleBtn",
										title: scriptRow === undefined
											? `放行 ${scriptGate}：在命令安全表里加一行，并记住这次跑的这份内容`
											: `改 ${scriptGate} 的放行方式：命令安全表里已经有这一行`,
										onClick: () => toggleRule(scriptKey),
									}, `${scriptRow === undefined ? "放行" : "修改"}：${scriptGate}`));
								// 面板两个选项只决定「前缀取多长」：改哪一档、绑不绑内容都不在这里问——
								// 档只有「允许」一种（放行就是把这类命令交给自己），内容绑定默认带上，
								// 想只要命令名就去命令安全表里那一格点掉。
								const scriptPick = range => setRuleCards(previous => ({
									...previous, [scriptKey]: { ...(previous[scriptKey] ?? {}), range, error: "" },
								}));
								const scriptRange = scriptState.range === "exact" ? "exact" : "prefix";
								const scriptPanel = (scriptGate !== "" && scriptState.open === true) ? h("div", { className: "dsa-rulePanel" },
									h("div", { className: "dsa-ruleRisk" },
										`这一行会写进命令安全表，以后 ${scriptGate} 不再逐次问你。`,
										h("strong", null, "脚本内容变了会重新问一次。")),
									h("div", { className: "dsa-ruleTiers" },
										// 两档都直接写出「会往命令表里写什么」：口语化的「参数随便带／只放行这一条」
										// 看不出落盘结果，用户没法判断选哪个。标题是判据，等宽那行是原文。
										h("button", {
											type: "button",
											className: "dsa-ruleTier" + (scriptRange === "prefix" ? " is-on" : ""),
											onClick: () => scriptPick("prefix"),
										},
											h("span", { className: "dsa-ruleTierName" }, "命令前缀"),
											h("code", { className: "dsa-ruleTierCmd" }, scriptPrefix),
											h("span", { className: "dsa-ruleTierHint" }, "参数怎么带都命中")),
										h("button", {
											type: "button",
											className: "dsa-ruleTier" + (scriptRange === "exact" ? " is-on" : ""),
											onClick: () => scriptPick("exact"),
										},
											h("span", { className: "dsa-ruleTierName" }, "完整命令"),
											h("code", { className: "dsa-ruleTierCmd" }, scriptExact),
											h("span", { className: "dsa-ruleTierHint" }, "只放行这一条"))),
									h("div", { className: "dsa-ruleFoot" },
										h(Button, {
											variant: "primary", size: "sm", disabled: scriptState.busy === true,
											onClick: () => void submitScript(scriptKey, {
												match: scriptRange === "exact" ? scriptExact : scriptPrefix,
												bind: { path: scriptPathText, hash: scriptHashNow },
											}),
										}, scriptState.busy === true ? "写入中…" : scriptRow === undefined ? "添加规则" : "保存修改"),
										h(Button, {
											variant: "ghost", size: "sm", disabled: scriptState.busy === true,
											onClick: () => closeRule(scriptKey),
										}, "取消")),
									scriptState.error ? h("div", { className: "dsa-ruleError" }, scriptState.error) : null) : null;
								const resultOpen = openResults[resultKey] === true;
								const resultButton = h("button", {
									type: "button", className: "dsa-resultBtn" + (resultFailed ? " is-failed" : ""),
									onClick: () => toggleResult(resultKey),
								}, resultOpen ? "收起" : "命令结果");
								// 只给「认不出操作类型的工具」这一档开入口：它判的是工具本身（这一档是「交 AI」，
								// 模型放行时人看不到卡），所以入口挂在事后的日志卡上——看到那条记录才想起来管它。
								const strangerHits = group.filter(entry => String(entry.rule ?? "").includes(STRANGER_ROW));
								const strangerTool = strangerHits.map(entry => String(entry.toolName ?? "").trim()).find(name => name !== "")
									?? String(head.toolName ?? "").trim();
								const strangerAt = strangerHits.reduce((at, entry) => Math.max(at, Number(entry.sequence ?? entry.timestamp ?? 0)), -1);
								const stranger = strangerTool === "" || strangerLatest.get(strangerTool) !== strangerAt ? null : strangerTool;
								const ruleKey = `${resultKey}-rule`;
								const ruleState = ruleStateOf(ruleKey);
								// 表里已经有这个工具的用户行 ⇒ 按钮是「修改」且要说出现在的档，
								// 没有才是「放行」。两态的悬浮文案各写各的：一句通用的
								// 「定一条规则」让人分不清点下去是新建还是覆盖。
								const rowNow = stranger === null ? undefined : toolRowOf(stranger);
								const nowWord = rowNow === undefined ? "" : (TIER_WORD[String(rowNow.action ?? "")] ?? String(rowNow.action ?? "未表态"));
								const ruleButton = stranger === null ? null : (ruleState.saved !== undefined
									? h("span", { className: "dsa-ruleSaved" }, `${ruleState.saved.created === true ? "已添加" : "已修改"}：${TIER_WORD[ruleState.saved.action] ?? ruleState.saved.action}`)
									: h("button", {
										type: "button", className: "dsa-ruleBtn",
										title: rowNow === undefined
											? `给 ${stranger} 加一条放行规则：以后这个工具不再逐次问你`
											: `改 ${stranger} 的处理方式：现在是「${nowWord}」，点开可换一档`,
										onClick: () => toggleRule(ruleKey),
									}, `${rowNow === undefined ? "放行" : "修改"}：${stranger}`));
								// 点开才出现风险说明与三档，按「添加」才落盘——误点一次不会悄悄改掉规则。
								// 风险那句是固定的：工具叫 search 也只说它「可能写盘、读文件、把内容发出去」。
								const rulePanel = (stranger !== null && ruleState.open === true) ? h("div", { className: "dsa-rulePanel" },
									// 末句单独加粗：前面是条件，最后四个字是人真正要做的动作，混在一段灰字里
									// 等于没强调。
									h("div", { className: "dsa-ruleRisk" },
										"插件工具不限于搜索——它也可能写盘、读文件、把内容发出去；放行之后这些都不再单独问你。",
										h("strong", null, "请认真识别。")),
									h("div", { className: "dsa-ruleTiers" }, ...RULE_TIERS.map(tier => h("button", {
										key: tier.value, type: "button",
										className: "dsa-ruleTier is-slim" + ((ruleState.action ?? "release") === tier.value ? " is-on" : ""),
										onClick: () => pickTier(ruleKey, tier.value),
									}, tier.label))),
									h("div", { className: "dsa-ruleFoot" },
										h(Button, {
											variant: "primary", size: "sm", disabled: ruleState.busy === true,
											onClick: () => void submitRule(ruleKey, stranger, ruleState.action ?? "release"),
										}, ruleState.busy === true ? "写入中…" : rowNow === undefined ? "添加规则" : "保存修改"),
										h(Button, {
											variant: "ghost", size: "sm", disabled: ruleState.busy === true,
											onClick: () => closeRule(ruleKey),
										}, "取消")),
									ruleState.error ? h("div", { className: "dsa-ruleError" }, ruleState.error) : null) : null;
								// 卡尾两颗按钮同占一个右对齐槽：命令结果在左、放行／修改在右。有子行时
								// 挂在最后一条子行上，没有子行就自己占一行——两种情形的右边距一致，
								// 「放行」不会因为多了个命令结果就换行掉到下面去。
								// 两颗按钮同槽：脚本那一档在左、工具那一档在右，顺序固定，
								// 同类卡同一个位置出现同一个东西。
								const tailSlot = (resultText === "" && ruleButton === null && scriptButton === null) ? null
									: h("span", { key: "tail", className: "dsa-resultSlot" },
										resultText === "" ? null : resultButton,
										scriptButton,
										ruleButton);
								const blockerText = blockers.map(entry => {
									const text = String(entry?.text ?? "").trim();
									const detail = String(entry?.detail ?? "").trim();
									return text === "" ? detail : (detail === "" ? text : `${text}：${detail}`);
								}).filter(Boolean).join("；");
								// 与下面「转人工」子行同一副胶囊、同一列宽：两个三字标签等宽等基线，
								// 一眼看出是同一流程的上下游，而不是一枚标签配一行小字。
								const blockerRow = blockerText === "" ? null : h("div", {
									key: "blocker", className: "dsa-entrySub dsa-entryReason",
								},
									h("span", { className: "dsa-chip t-ask" }, "未放行"),
									h("span", { className: "dsa-entrySubText" }, blockerText));
								const subs = spoke.map((entry, at) => h("div", {
									key: entry.id ?? `${entry.sequence}`, className: "dsa-entrySub",
								},
									h("span", { className: "dsa-chip " + tone(entry) }, DECISION_LABEL[entry.decision] ?? entry.decision ?? "-"),
									h("span", { className: "dsa-entrySubText" }, subTextOf(entry)),
									(at === spoke.length - 1) ? tailSlot : null));
								const more = (blockerRow !== null || subs.length > 0 || tailSlot !== null) ? h("div", { className: "dsa-entryMore" },
									blockerRow,
									...subs,
									// 没有子行时按钮单独占一行，仍靠右，位置不乱跳。
									(subs.length === 0 && tailSlot !== null)
										? h("div", { key: "tailRow", className: "dsa-entrySub is-tail" }, tailSlot) : null,
									(resultOpen && resultText !== "") ? h("div", { key: "text", className: "dsa-result" + (resultFailed ? " is-failed" : "") },
										h("div", { className: "dsa-resultHead" }, "命令结果",
											h("span", { className: "dsa-resultStat" }, `${resultText.split("\n").length} 行`)),
										h("div", { className: "dsa-resultText" }, resultText)) : null) : null;
								// 命令块按台账原文整条显示（换行还原＋两行封顶），不剥开头的工具名。
								// 工具名另在详情条最前报一次（带「工具」二字）：所有卡同一形，长命令也认得出是谁。
								const cmdText = head.commandPreview ? cmdBodyOf(head.commandPreview) : "";
								const toolTag = cmdToolOf(head, cmdText);
								const cmdLong = cmdText !== "" && cmdLongOf(cmdText);
								const cmdOpen = openCmds[resultKey] === true;
								// 命令块只剩正文：工具名与「全文」已经并进上面的详情条，不再单独占一条头条。
								// 正文仍是换行还原＋两行封顶，超长才给「全文」。
								const cmdMore = cmdLong ? h("button", {
									type: "button", key: "more", className: "dsa-cmdMore",
									onClick: () => toggleCmd(resultKey),
								}, cmdOpen ? "收起" : "全文") : null;
								const cmdBlock = cmdText === "" ? null : h("div", {
									key: "cmd",
									className: "dsa-cmd" + (cmdOpen ? " is-open" : ""),
								},
									h("div", { className: "dsa-cmdBody" + (cmdLong && cmdOpen === false ? " is-clip" : "") }, cmdText));
								return h("div", {
									key: head.id ?? `${head.sequence}-${head.timestamp}`,
									// 色条与胶囊同一判据：两处各写一遍迟早对不上。
									className: `dsa-item dsa-entry tone-${tone(badge).slice(2)}`,
								},
									h("div", { className: "dsa-entryHead" },
										h("span", { className: "dsa-chip " + tone(badge) }, DECISION_LABEL[badge.decision] ?? badge.decision ?? "-"),
										h("span", { className: "dsa-entryCategory" }, CATEGORY_LABEL[head.category] ?? head.category ?? "-"),
										callChip,
										h("span", { className: "dsa-entryTime" }, when(head.timestamp))),
									entryDetailOf(head, {
										tool: toolTag,
										more: cmdMore,
									}),
									cmdBlock,
									head.message ? h("div", { className: "dsa-entrySummary" },
										isAiNote(head) ? h("span", { className: "dsa-aiTag" }, "AI 评审") : null,
										h("span", { className: "dsa-entrySummaryText" }, head.message)) : null,
									more,
									rulePanel,
									scriptPanel);
							})),
				// 会话标签一次读全会话（上限在请求里给），没有第二页可翻。
				embedded === true ? null : h("div", { className: "dsa-pager" },
					h(Button, { variant: "ghost", size: "sm", disabled: offset <= 0, onClick: () => onFilter({ offset: Math.max(0, offset - 50) }) }, "上一页"),
					h("span", { className: "dsa-pagerInfo" },
						counting ? "统计中…" : (matched === 0 ? "0 条" : `${offset + 1}–${pageEnd} / ${matched} 条`)),
					h(Button, { variant: "ghost", size: "sm", disabled: counting || pageEnd >= matched, onClick: () => onFilter({ offset: offset + 50 }) }, "下一页")));
		}


		// 审计标签里那条 3px 浅灰竖线不是本插件画的：是宿主 ConversationRoot 的
		// 「内容列宽拖柄」[data-width-handle]（z-index:8，渐变实段跟鼠标 Y），
		// 正好压在「刷新」按钮上。抬本卡片的层叠去盖它是死路——composer 输入框
		// z-index 7／弹菜单时 9，能盖住拖柄的层必然同时盖住输入框（记忆闸 0.2.7
		// 早就量过这条 z 序死锁）。所以由本标签在「挂载＝标签激活」期间自己注入一条
		// 全局样式把拖柄藏起来，切走即恢复；只认自己的 data-handle-guard，不碰别人的。
		const HANDLE_GUARD_ID = "dsh-auto-approval-frame";
		function guardWidthHandle() {
			const doc = globalThis.document;
			if (doc == null || typeof doc.querySelector !== "function")
				return;
			if (doc.querySelector(`style[data-handle-guard="${HANDLE_GUARD_ID}"]`) != null)
				return;
			const tag = doc.createElement("style");
			tag.setAttribute("data-plugin", PLUGIN_NAME);
			tag.setAttribute("data-handle-guard", HANDLE_GUARD_ID);
			tag.textContent = "[data-width-handle]{display:none!important}";
			doc.head?.appendChild(tag);
		}
		function unguardWidthHandle() {
			const doc = globalThis.document;
			if (doc == null || typeof doc.querySelector !== "function")
				return;
			const tag = doc.querySelector(`style[data-handle-guard="${HANDLE_GUARD_ID}"]`);
			if (tag != null)
				tag.remove();
		}
		// 「设置」直达的目标是宿主 RowDetail（plugins.row.config 的 view:"page"），
		// 不是组合包详情页。宿主公开的 pluginNavigation 只有 openList/openBundle，
		// openBundle 只把视图推到 kind:"package"，包页上还得再点一次行「配置」。
		// 宿主把导航 store 挂在 main 面板注册项的 options.store 上，store.create()
		// 返回注册时那个固定 instance，所以可以直接 setView 选到「某一行」。
		// 还有个坑：ctx.layout 没写进 inject 时是 undefined（死链），服务要用
		// cordis 的 ctx.get 读（"without the inject requirement"），且 pluginNavigation
		// 只在插件页有权限时提供 —— 所以先选中插件面板，再读服务与 store。
		const PLUGIN_PANEL = "plugins";
		const ROW_DETAIL_SELECTOR = `[data-plugin-row-detail="${ROW_CONFIG_KEY}"]`;
		const PACKAGE_CARD_SELECTOR = `[data-plugin-package="${PACKAGE_NAME}"]`;

		function hostService(ctx, name) {
			let value = null;
			try {
				if (typeof ctx?.get === "function")
					value = ctx.get(name);
			}
			catch {
				// 老宿主的 get 可能对未提供的服务抛错：退回属性读取。
			}
			// 有些宿主把服务直接挂在 ctx 上（写进 inject 才会出现），一并认。
			return value ?? ctx?.[name] ?? null;
		}

		function pluginViewStore(ctx) {
			try {
				const entries = typeof ctx?.slots?.entries === "function" ? ctx.slots.entries("main") : null;
				const panel = (entries ?? []).find(entry => entry?.options?.key === PLUGIN_PANEL);
				if (panel == null)
					return null;
				// StoredEntry 把 store 放在顶层，renderer 的 erased options 里也留了一份；
				// 两种形状都试，取第一个真能 setView 的实例，不赌宿主的存放位置。
				for (const raw of [panel.store, panel.options?.store]) {
					const handle = typeof raw === "function" ? raw() : raw;
					const instance = typeof handle?.create === "function" ? handle.create() : handle;
					if (typeof instance?.actions?.setView === "function")
						return instance;
				}
				return null;
			}
			catch {
				return null;
			}
		}

		function selectPluginRow(store) {
			try {
				if (typeof store.actions.setTab === "function")
					store.actions.setTab("installed");
				store.actions.setView({ kind: "row", name: PACKAGE_NAME, rowId: ROW_ID });
				return true;
			}
			catch {
				return false;
			}
		}

		// 拿不到 store 时借宿主自己那颗「配置」按钮完成跳转：pkgOrigin／returnTab
		// 由宿主自己算，不去猜内部 view 形状。返回 true＝已到目标页或点中行按钮。
		function clickPluginRow() {
			const doc = globalThis.document;
			if (doc == null || typeof doc.querySelectorAll !== "function")
				return false;
			if (typeof doc.querySelector === "function" && doc.querySelector(ROW_DETAIL_SELECTOR) != null)
				return true;
			const rows = doc.querySelectorAll("[data-plugin-row]");
			for (const row of rows) {
				const id = row.getAttribute("data-plugin-row");
				// 精确认本行；包详情页只列出本包的行时，单行即本行（entryId 可能带前缀）。
				if (id !== ROW_ID && id !== PACKAGE_NAME && rows.length !== 1)
					continue;
				const config = row.querySelectorAll("button[aria-label]")
					.find(btn => btn.getAttribute("role") !== "switch");
				if (config != null && typeof config.click === "function") {
					config.click();
					return true;
				}
			}
			// 还停在列表页：先点本包卡片进详情，下一轮再点行。
			if (typeof doc.querySelector === "function") {
				const card = doc.querySelector(PACKAGE_CARD_SELECTOR);
				const open = card?.querySelectorAll?.("button[aria-label]")
					?.find(btn => btn.getAttribute("role") !== "switch");
				if (open != null && typeof open.click === "function")
					open.click();
			}
			return false;
		}

		function drivePluginRow(attempt = 0) {
			if (clickPluginRow() === true)
				return;
			if (attempt >= 12)
				return;
			setTimeout(() => drivePluginRow(attempt + 1), 50);
		}

		function openPluginSettings() {
			const ctx = hostCtx;
			if (ctx == null)
				return false;
			let opened = false;
			// 先选中插件面板：它一挂上，pluginNavigation 与 main 面板的 store 才存在。
			const layout = hostService(ctx, "layout");
			if (typeof layout?.selectPanel === "function") {
				try {
					layout.selectPanel(PLUGIN_PANEL);
					opened = true;
				}
				catch {
					// 面板还没注册：后面还有导航服务和 DOM 兜底。
				}
			}
			const nav = hostService(ctx, "pluginNavigation");
			if (typeof nav?.openBundle === "function") {
				try {
					nav.openBundle(PACKAGE_NAME);
					opened = true;
				}
				catch {
					// 服务在但抛错：别把按钮做成死链。
				}
			}
			const store = pluginViewStore(ctx);
			if (store !== null && selectPluginRow(store))
				return true;
			if (opened) {
				drivePluginRow();
				return true;
			}
			return false;
		}

		// 会话头的「审计」标签：默认列**这个会话**，下拉可切到它派出的子会话。
		// 数据面还是一条 `/audit?sessionId=…&limit=200`（加四项筛选参数），服务端按整串
		// 相等筛 sessionId 或 originSessionId（`lib/frame/audit.js` 的 prepareFilters）。
		// 卡片与全局审计中心共用同一份渲染（embedded），所以「放行／修改」在这里一样能用。
		// 关掉这个入口只影响标签本身，台账照写（开关在设置页-审计中心，默认开）。
		function ConversationAudit(props) {
			react.useEffect(() => settingsStylesheet("dsh-auto-approval-frame/audit-tab"), []);
			// 本视图在 DOM 中 ⇔ 审计标签激活；激活期间藏宿主列宽拖柄，切走恢复。
			react.useEffect(() => { guardWidthHandle(); return unguardWidthHandle; }, []);
			const sessionId = typeof props?.sessionId === "string" ? props.sessionId : "";
			const [q, setQ] = react.useState("");
			const [range, setRange] = react.useState("all");
			const [decision, setDecision] = react.useState("");
			const [layer, setLayer] = react.useState("");
			const [category, setCategory] = react.useState("");
			// 空串＝看根会话；非空＝选中某个子代理，只列它的记录。
			const [selectedSession, setSelectedSession] = react.useState("");
			const [childSessions, setChildSessions] = react.useState([]);
			const [tick, setTick] = react.useState(0);
			const [toolRows, setToolRows] = react.useState([]);
			const [commandRows, setCommandRows] = react.useState([]);
			const [audit, setAudit] = react.useState({
				status: "loading", entries: [], matched: null, total: null, segments: 0, chain: null, error: "",
			});
			// 下拉项从落账里的 originSessionId 派生，不摸宿主内部的会话目录。
			// 显示名用落账时记下的 name；没有就照实显示 ID，不编一个名字出来。
			const childSessionsOf = entries => {
				const byId = new Map();
				for (const entry of entries) {
					const id = typeof entry?.originSessionId === "string" ? entry.originSessionId : "";
					if (id === "" || id === sessionId)
						continue;
					const name = typeof entry?.originSessionName === "string" ? entry.originSessionName.trim() : "";
					const prior = byId.get(id);
					if (prior === undefined)
						byId.set(id, { id, label: name === "" ? id : name });
					else if (prior.label === id && name !== "")
						prior.label = name;
				}
				return [...byId.values()];
			};
			const targetSession = selectedSession === "" ? sessionId : selectedSession;
			// 四项筛选与搜索都走同一份 auditQuery，服务端全量路与索引路同口径。
			// 人工答复照旧留着——它是这个会话里最该被看见的一行。
			const filters = { range, decision, layer, category, q, offset: 0,
				hideBoot: true, hideConfig: true, hideHuman: false };
			const query = auditQuery(filters, null, { sessionId: targetSession, limit: 200 });
			// tick 是这张标签的刷新号：审计记录和规则表都吃它。只给规则表吃，点刷新
			// 就只重读「放行／修改」那一档，判定记录还停在打开标签那一刻＝用户说的没反应。
			react.useEffect(() => {
				if (targetSession === "") return undefined;
				// 换筛选／换会话先把条数清空，等这一轮计数回来再填。
				// 列表回调不许再把 matched/total 重置成 null——计数比列表轻、常先回来，
				// 列表后到一覆盖就永远停在「统计中」（实机撞过）。
				setAudit(current => ({ ...current, status: "loading", matched: null, total: null, error: "" }));
				// 两段式：列表先出，条数后补（见 loadAudit）。
				return loadAudit(query, targetSession, {
					list: body => {
						const entries = Array.isArray(body.entries) ? body.entries : [];
						// 只有看根会话时才重建选项表：切到某个子会话后回来的行只剩它自己，
						// 拿这份去覆盖会把其余子代理从下拉里抹掉。
						if (selectedSession === "")
							setChildSessions(childSessionsOf(entries));
						setAudit(current => ({
							status: "ready",
							entries,
							matched: current.matched,
							total: current.total,
							segments: Number(body.segments ?? 0),
							chain: body.chain ?? null,
							error: "",
						}));
					},
					counts: count => {
						// 索引给的是这个根会话下全量子代理，不受最近 200 条窗口限制。
						// 选中子会话时那次计数只问到它自己，不能拿来回写整张选项表。
						if (selectedSession === "" && Array.isArray(count?.origins))
							setChildSessions(count.origins
								.filter(item => typeof item?.id === "string" && item.id !== "")
								.map(item => ({ id: item.id,
									label: typeof item.name === "string" && item.name.trim() !== "" ? item.name.trim() : item.id })));
						setAudit(current => count === null
							? current
							: { ...current, matched: Number(count.matched ?? 0), total: Number(count.total ?? 0),
								segments: Number(count.segments ?? current.segments) });
					},
					fail: cause => setAudit({ status: "failed", entries: [], matched: null, total: null,
						segments: 0, chain: null, error: String(cause?.message ?? cause) }),
				});
			}, [query, targetSession, tick, sessionId]);
			// 工具规则表：卡上的「放行／修改」要靠它判有没有这一行、现在停在哪个档。
			// 刷新时一并重读——刚在这里定完规则，回来这里要能看出「修改」而不是「放行」。
			react.useEffect(() => {
				let alive = true;
				fetch(FRAME_ROUTE, { credentials: "same-origin", cache: "no-store" })
					.then(response => response.json())
					.then(body => {
						if (!alive) return;
						setToolRows(Array.isArray(body?.rows?.tool) ? body.rows.tool : []);
						// 脚本那一档落在命令表里：同一个接口顺手取回，按钮才能说「放行」还是「修改」。
						setCommandRows(Array.isArray(body?.rows?.command) ? body.rows.command : []);
					})
					.catch(() => { });
				return () => { alive = false; };
			}, [tick]);
			if (sessionId === "")
				return h("div", { className: "dsa-convAudit" },
					h("div", { className: "dsa-emptyList" }, "没有当前会话，读不到它的审计。"));
			return h("div", { className: "dsa-convAudit" },
				h(AuditCenter, {
					audit, filters, toolRows, commandRows, embedded: true,
					sessionOptions: childSessions, selectedSession,
					onFilter: next => {
						if (typeof next?.q === "string") setQ(next.q);
						if (typeof next?.range === "string") setRange(next.range);
						if (typeof next?.decision === "string") setDecision(next.decision);
						if (typeof next?.layer === "string") setLayer(next.layer);
						if (typeof next?.category === "string") setCategory(next.category);
						if (typeof next?.sessionId === "string") setSelectedSession(next.sessionId);
					},
					onRefresh: () => setTick(value => value + 1),
					onOpenSettings: openPluginSettings,
					emptyText: "这个会话还没有判定记录。",
				}));
		}

		// 规则表、判定链条、摘要列表的样式集中在这里：内联 style 给不了 :hover
		// 和 disabled 态，而这套页面全靠这两态才看得清。全部走宿主设计令牌，
		// 深浅色自动跟随。
		function settingsCss() {
			// 梯度的三层必须都能在浅主题下现形：宿主的 bg-layer-1/2/3 在浅色下全是 #fff
			// （实测 theme.css：layer-1＝layer-2＝layer-3＝neutral-bluish-00），靠它拉层级等于没拉，
			// 这就是"卡深行淡、一片白"的根因。所以：底用极浅一档（浅＝黑 2.2%／深＝白 4.5%，
			// 靠主题选择器分开，只比卡底深一点点），框用 l3（卡）→l2（行）→l1（控件）三档，
			// 片用半灰——投影一律不上。
			const line = "var(--dsw-alias-border-l1)";
			const edge = "var(--dsw-alias-border-l2)";
			const frame = "var(--dsw-alias-border-l3)";
			const chip = "rgba(127,127,127,.14)";
			const fill = "var(--dsw-alias-bg-layer-2)";
			const mute = "var(--dsw-alias-label-tertiary)";
				return [
				// 排版系统（自定标尺，4px 节奏）：
				// 一套 4px 节奏 + 五级字阶（19/15/14/13/12）+ 三级色阶（primary/secondary/tertiary）。
				// 区分度靠"字号×字重×色阶"三者同时拉开，卡与行各用一档边框色。
				".dsa-page{--r1:4px;--r2:8px;--r3:12px;--r4:16px;--r5:24px;--dsa-row:rgba(0,0,0,.022);display:flex;flex-direction:column;gap:28px;padding:4px 0 28px;max-width:920px}",
					// 行底只比卡底深一点点：再深就变成“灰块套白卡”，读起来反而累。
					// 深浅主题各自定一档（宿主的主题选择器＝body[data-ds-dark-theme]）。
					"body[data-ds-dark-theme] .dsa-page{--dsa-row:rgba(255,255,255,.045)}",
				// 会话头的「审计」标签：同一个变量集（卡片的圆角／行底都读它们），
				// 换一处挂载点必须重声明一次，否则卡片会掉回宿主默认值。
				// 会话标签的宽度取中间值：贴着左边会显得歪（右侧空一大片），撑满整窗又太散。
				// 定一个上限再水平居中，宽屏下两侧留白对称，窄屏下自动退回全宽。
				".dsa-convAudit{--r1:4px;--r2:8px;--r3:12px;--r4:16px;--r5:24px;--dsa-row:rgba(0,0,0,.022);box-sizing:border-box;width:100%;max-width:920px;margin-inline:auto;display:flex;flex-direction:column;gap:12px;padding:16px 20px 24px}",
				"body[data-ds-dark-theme] .dsa-convAudit{--dsa-row:rgba(255,255,255,.045)}",
					".dsa-pageHead{display:flex;flex-direction:column;gap:10px}",
					".dsa-pageTitle{font-size:20px;font-weight:650;letter-spacing:-.015em;line-height:1.35;color:var(--dsw-alias-label-primary)}",
					".dsa-pageDesc{font-size:13px;line-height:1.8;color:var(--dsw-alias-label-secondary);border-left:2px solid " + edge + ";padding-left:12px}",
					".dsa-card{display:flex;flex-direction:column;gap:14px;padding:20px;border:1px solid " + frame + ";border-radius:16px;background:var(--dsw-alias-bg-layer-1)}",
					".dsa-cardHead{display:flex;align-items:center;gap:var(--r2)}",
					".dsa-cardBar{width:3px;height:15px;border-radius:2px;flex:none;background:var(--dsw-alias-border-brand,#6366f1)}",
					".dsa-cardTitle{font-size:16px;font-weight:650;letter-spacing:-.01em;color:var(--dsw-alias-label-primary)}",
					".dsa-cardBadge{font-size:12px;font-weight:600;padding:2px 8px;border-radius:999px;background:" + chip + ";color:" + mute + "}",
					".dsa-cardSwitch{display:inline-flex;align-items:center;gap:8px;margin-left:auto}",
					".dsa-cardSwitchLabel{font-size:13px;font-weight:600;color:var(--dsw-alias-label-secondary)}",
					".dsa-cardDesc{font-size:13px;line-height:1.8;color:var(--dsw-alias-label-secondary);border-left:2px solid " + edge + ";padding-left:12px}",
					".dsa-body{display:flex;flex-direction:column;gap:12px}",
					".dsa-item{display:flex;align-items:center;gap:12px;padding:16px 18px;border:1px solid " + edge + ";border-radius:12px;background:var(--dsa-row)}", 
					".dsa-field{justify-content:space-between;gap:var(--r4)}",
					".dsa-field.is-wide{align-items:stretch;flex-direction:column;gap:10px}",
					".dsa-field.is-disabled{opacity:.6}",
					".dsa-fieldText{display:flex;flex-direction:column;gap:6px;min-width:0;flex:1 1 auto}",
					".dsa-fieldLabel{font-size:15px;font-weight:600;letter-spacing:-.005em;line-height:1.45;color:var(--dsw-alias-label-primary)}",
					".dsa-fieldHint{font-size:13px;font-weight:400;line-height:1.7;color:var(--dsw-alias-label-secondary)}",
					".dsa-fieldControl{flex:0 0 auto;display:flex;align-items:center;gap:var(--r2);justify-content:flex-end;min-width:200px}",
					".dsa-field.is-wide .dsa-fieldControl{min-width:0;width:100%;justify-content:stretch}",
					".dsa-number{width:120px}",
					".dsa-text{width:220px}",
					".dsa-list{width:100%;min-height:88px;padding:10px 12px;box-sizing:border-box;resize:vertical;font-family:var(--dsw-font-markdown-code-block,ui-monospace,monospace);font-size:14px;line-height:1.75;color:var(--dsw-alias-label-primary);background:var(--dsw-alias-bg-layer-1);border:1px solid var(--dsw-alias-border-l2);border-radius:10px}",
					".dsa-list:focus{outline:none;border-color:var(--dsw-alias-border-brand,#6366f1)}",
					".dsa-readonly{padding:2px 2px 0;font-size:13px;line-height:1.8;color:" + mute + "}",
					".dsa-advBtn{align-self:flex-start;padding:5px 12px;border-radius:999px;border:1px solid " + edge + ";background:var(--dsw-alias-bg-layer-1);cursor:pointer;font-size:13px;font-weight:500;color:var(--dsw-alias-label-secondary)}",
					".dsa-advBtn:hover{border-color:var(--dsw-alias-border-brand,#6366f1);color:var(--dsw-alias-label-primary)}",
					".dsa-notice{padding:12px 14px;border-radius:12px;background:rgba(210,153,34,.12);border:1px solid rgba(210,153,34,.35);font-size:13px;line-height:1.7;color:var(--dsw-alias-state-warning-primary,#d29922)}",
					".dsa-noticeCode{margin:8px 0 0;padding:8px 10px;border-radius:8px;background:rgba(127,127,127,.10);font:12px/1.6 var(--dsw-font-markdown-code-block,ui-monospace,monospace);white-space:pre-wrap;color:var(--dsw-alias-label-primary);overflow:auto}",
					".dsa-presetPicker{display:flex;flex-direction:column;gap:8px}",
					// 保存条：干净态只是页尾一行，不必一直压在页面上；只有确实有改动待保存时才升格成
					// 粘在视口下沿的悬浮条。按钮靠右（次要的撤销在左、主操作保存落最右），说明文字留在左侧。
					".dsa-footer{justify-content:flex-end;align-items:center;gap:12px;padding:2px 0;display:flex}",
					".dsa-status,.dsa-error,.dsa-ok{margin-right:auto}",
					".dsa-footer.is-dirty{position:sticky;bottom:12px;z-index:4;padding:10px 14px;border:1px solid " + frame + ";border-radius:14px;background:var(--dsw-alias-bg-layer-1)}",
					".dsa-status{font-size:13px;color:" + mute + "}",
					".dsa-error{font-size:13px;color:var(--dsw-alias-state-error-primary,#f85149)}",
					".dsa-ok{font-size:13px;color:var(--dsw-alias-state-success-primary,#2ea043)}",
					// 判定链条
					".dsa-ladder{display:flex;flex-wrap:wrap;gap:6px}",
					".dsa-step{display:inline-flex;align-items:center;gap:6px;padding:4px 10px 4px 5px;border-radius:999px;border:1px solid " + edge + ";background:var(--dsw-alias-bg-layer-1);cursor:pointer;font-size:13px;color:var(--dsw-alias-label-secondary)}",
					".dsa-step:hover{border-color:var(--dsw-alias-border-brand,#6366f1)}",
					".dsa-stepNo{display:inline-flex;align-items:center;justify-content:center;width:18px;height:18px;border-radius:999px;background:" + chip + ";font-size:12px;font-weight:700;color:" + mute + "}",
					".dsa-stepName{font-size:13px;font-weight:650;color:var(--dsw-alias-label-primary)}",
					".dsa-stepTag{font-size:12px;color:" + mute + "}",
					".dsa-stepTag.is-on{color:var(--dsw-alias-state-success-primary,#2ea043)}",
					// 试算
					".dsa-dry{display:flex;flex-direction:column;gap:14px;padding:24px;border:1px solid var(--dsw-alias-border-brand,rgba(99,102,241,.45));border-radius:16px;background:var(--dsw-alias-bg-layer-1)}",
					".dsa-dryTop{align-items:baseline;gap:10px;flex-wrap:wrap;display:flex}",
					".dsa-dryBar{align-items:center;gap:10px;display:flex}",
					".dsa-dryInputWrap{flex:1 1 auto;min-width:0;display:block}",
					// 宿主的输入框自带宽度（甚至可能是行内样式），不给 !important 就还是那一小截。
					// 顺手把它加高加大：一行命令七八十个字符，太小根本没法核对粘进来的东西。
					// 顶住宿主输入框的自带宽度（不给 !important 就压不过），但封顶在 460px：
					// 铺满整行太长、42px 太高，两样都不合适。
					".dsa-dryInputWrap>*,.dsa-dryInputWrap input{box-sizing:border-box;min-width:0}",
					".dsa-dryInputWrap input{width:100%!important;max-width:460px}",
					".dsa-dryInputWrap input{min-height:32px;padding:0 10px;font-size:14px;line-height:1.4}",
					".dsa-dryPrompt{font-size:14px;font-weight:600;color:var(--dsw-alias-label-secondary);flex:none}",
					".dsa-dryHint{font-size:13px;line-height:1.7;color:" + mute + "}",
					".dsa-dryOut{display:flex;flex-direction:column;gap:10px}",
					".dsa-dryVerdict{display:flex;align-items:baseline;gap:8px;font-size:15px;font-weight:650;line-height:1.5;color:var(--dsw-alias-label-primary)}",
					".dsa-dryVerdictLabel{font-size:12px;font-weight:600;letter-spacing:.04em;color:" + mute + "}",
					".dsa-dryAs{font-size:13px;font-weight:400;color:" + mute + "}",
					".dsa-drySteps{display:flex;flex-direction:column;gap:2px;margin:0;padding:0;list-style:none}",
					".dsa-dryStep{display:grid;grid-template-columns:26px 88px 68px minmax(0,1fr);align-items:baseline;gap:10px;padding:6px 8px;border-radius:8px;font-size:14px}",
					".dsa-dryStep:nth-child(odd){background:var(--dsa-row)}",
					".dsa-dryStepNo{font-size:12px;font-weight:700;color:" + mute + "}",
					".dsa-dryStepName{font-weight:600;color:var(--dsw-alias-label-primary)}",
					".dsa-dryStepState{font-size:13px;font-weight:650}",
					".dsa-dryStep.t-allow .dsa-dryStepState{color:var(--dsw-alias-state-success-primary,#2ea043)}",
					".dsa-dryStep.t-ask .dsa-dryStepState{color:var(--dsw-alias-state-warning-primary,#d29922)}",
					".dsa-dryStep.t-deny .dsa-dryStepState{color:var(--dsw-alias-state-error-primary,#f85149)}",
					".dsa-dryStep.t-silent .dsa-dryStepState{color:" + mute + "}",
					".dsa-dryStepWhy{font-size:13px;line-height:1.6;color:var(--dsw-alias-label-secondary);overflow-wrap:anywhere}",
					// 摘要列表
					".dsa-summary{display:flex;flex-direction:column;gap:12px}",
										".dsa-summaryItem{display:flex;align-items:stretch;gap:8px}",
					".dsa-summaryItem .dsa-summaryRow{flex:1 1 auto;width:auto;min-width:0}",
					".dsa-resetPlane{flex:none;display:inline-flex;align-items:center;white-space:nowrap;min-height:30px;padding:0 14px;border-radius:8px;border:1px solid " + edge + ";background:var(--dsw-alias-bg-layer-1);cursor:pointer;font-size:14px;font-weight:500;line-height:1.2;color:" + mute + "}",
					".dsa-resetPlane:hover{border-color:var(--dsw-alias-border-brand,#6366f1);color:var(--dsw-alias-label-primary)}",
					".dsa-summaryRow{width:100%;text-align:left;gap:14px;cursor:pointer;transition:border-color .12s ease}",
					".dsa-summaryRow:hover{border-color:var(--dsw-alias-border-brand,#6366f1)}",
					".dsa-tile{display:inline-flex;align-items:center;justify-content:center;width:30px;height:30px;flex:none;border-radius:9px;background:" + chip + ";color:var(--dsw-alias-label-secondary)}",
					".dsa-summaryRow:hover .dsa-tile{color:var(--dsw-alias-border-brand,#6366f1)}",
					".dsa-summaryText{display:flex;flex-direction:column;gap:5px;flex:1 1 auto;min-width:0}",
					".dsa-summaryTitle{font-size:15px;font-weight:650;color:var(--dsw-alias-label-primary)}",
					".dsa-summaryDesc{font-size:13px;line-height:1.7;color:var(--dsw-alias-label-secondary)}",
					".dsa-summaryCount{flex:none;font-size:13px;font-weight:650;padding:3px 9px;border-radius:999px;background:" + chip + ";color:var(--dsw-alias-label-secondary)}",
					".dsa-summaryCount.is-set{color:var(--dsw-alias-label-primary)}",
					".dsa-summaryPreset{flex:none;font-size:12px;padding:3px 9px;border-radius:999px;border:1px dashed var(--dsw-alias-border-l2);color:" + mute + "}",
					".dsa-chevron{flex:none;font-size:17px;line-height:1;color:" + mute + "}",
					// 明细页
					".dsa-detail{display:flex;flex-direction:column;gap:2px}",
					".dsa-detailHead{display:flex;align-items:center;gap:10px;padding-bottom:10px;border-bottom:1px solid " + line + "}",
					".dsa-detail.is-embedded .dsa-detailHead{padding:4px 0 10px}",
					".dsa-back{border:1px solid " + edge + ";background:var(--dsw-alias-bg-layer-1);cursor:pointer;font-size:13px;border-radius:8px;padding:3px 9px;color:var(--dsw-alias-label-secondary)}",
					".dsa-back:hover{color:var(--dsw-alias-label-primary);border-color:var(--dsw-alias-border-l2)}",
					".dsa-detailTitle{font-size:16px;font-weight:650;letter-spacing:-.01em;color:var(--dsw-alias-label-primary)}",
					".dsa-detailCount{font-size:13px;color:" + mute + "}",
					// 工具条是一行，也是这页唯一的"动手处"；说明退成一条带左线的灰字。
					".dsa-tool{gap:10px;flex-wrap:wrap;padding:10px 12px;border-color:" + frame + ";background:var(--dsw-alias-bg-layer-1)}",
					".dsa-addWrap{flex:1 1 240px;min-width:200px}",
					".dsa-toolDefaults{display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap}",
					".dsa-defaultsLabel{font-size:13px;font-weight:600;color:var(--dsw-alias-label-secondary)}",
					".dsa-note{margin:4px 0 12px;padding:2px 0 2px 12px;border-left:2px solid " + edge + ";font-size:13px;line-height:1.8;color:var(--dsw-alias-label-secondary)}",
					".dsa-emptyList{padding:14px 16px;border:1px dashed " + edge + ";border-radius:12px;font-size:13px;color:" + mute + "}",
					".dsa-sectionCount{font-size:12px;font-weight:600;padding:1px 7px;border-radius:999px;background:" + chip + ";color:var(--dsw-alias-label-secondary)}",
					// 一句话规则行：读序＝语法序（当 X 匹配 Y 时 → 动作）
					// 自滚：预设行也在表里，五张表任何一张都能长到几十行；让它自己滚，
					// 批量操作条与「恢复默认」才不会被顶出去。
					// 高度跟视口走：写死 420px 时一行两层只装得下四条，大屏上大半个窗口是空的。
					".dsa-rules{display:flex;flex-direction:column;gap:8px;max-height:min(72vh,880px);overflow-y:auto;overscroll-behavior:contain;padding-right:2px}",
					// 多选态：左边那道高亮换色＋淡底，一眼看出「这几条被点了」，不必去找勾选框。
					".dsa-sent.is-picked{box-shadow:inset 3px 0 0 rgba(56,139,253,.85);background:rgba(56,139,253,.06)}",
					".dsa-rulesFoot{display:flex;align-items:center;gap:8px;justify-content:flex-end;margin-top:8px;flex-wrap:wrap}",
					// 一行＝一行网格：编号｜句子｜条件｜动作片｜操作。列固定，所以「人工／拒绝」
					// 在五张表里都竖着排齐；预设行也走同一套列、同样编号，只是不能删／调序。
					// 一行分两层：上层是编号／主语／条件／行操作，下层是读／写／删的动作片。
					".dsa-sent{align-items:stretch;flex-direction:column;gap:6px;padding:12px 14px;display:flex;box-shadow:inset 3px 0 0 var(--dsw-alias-border-l2,rgba(127,127,127,.3))}",
					".dsa-sentTop{align-items:center;gap:8px;display:flex}",
					".dsa-sentGap{flex:1 1 auto;min-width:0}",
					".dsa-sentBottom{align-items:center;gap:16px;display:flex;flex-wrap:wrap}",
					".dsa-ruleNo{justify-self:center;display:inline-flex;align-items:center;justify-content:center;width:20px;height:20px;border-radius:7px;background:" + chip + ";font-size:12px;font-weight:700;color:var(--dsw-alias-label-primary)}",
					".dsa-ruleNo.is-blank{background:0 0}",
					".dsa-sent.tone-ask{box-shadow:inset 3px 0 0 var(--dsw-alias-state-warning-primary,#d29922)}",
					".dsa-sent.tone-deny{box-shadow:inset 3px 0 0 var(--dsw-alias-state-error-primary,#f85149)}",
					".dsa-sent.tone-release{box-shadow:inset 3px 0 0 var(--dsw-alias-state-success-primary,#2ea043)}",
					".dsa-sent.tone-ai{box-shadow:inset 3px 0 0 #6366F1}",
					".dsa-groupTitle{font-size:13px;font-weight:650;color:" + mute + ";margin:12px 0 2px}",
					".dsa-sent.is-preset{border-style:dashed;box-shadow:none;background:transparent}",
					".dsa-sentHead{white-space:nowrap;align-items:center;gap:6px;display:inline-flex}",
					".dsa-sentLead{font-size:13px;color:var(--dsw-alias-label-secondary)}",
					".dsa-sentNoun{font-size:13px;font-weight:650;color:var(--dsw-alias-label-primary)}",
					".dsa-sentTag{font-size:12px;font-weight:650;padding:2px 7px;border-radius:6px;border:1px dashed var(--dsw-alias-border-l2);color:" + mute + "}",
					// 内容绑定那一格：绑过＝实线绿片（能点开）；没绑＝沿用 dashed 小字（只说明，不可点）。
					".dsa-bindWrap{position:relative;display:inline-flex;align-items:center}",
					".dsa-bindTag{font-size:12px;font-weight:650;padding:2px 7px;border-radius:6px;border:1px solid var(--dsw-alias-state-success-primary,#2ea043);background:rgba(46,160,67,.10);color:var(--dsw-alias-state-success-primary,#2ea043);font-family:inherit;cursor:pointer;line-height:1.45}",
					".dsa-bindTag:hover{background:rgba(46,160,67,.18)}",
					".dsa-bindTag.is-open{background:rgba(46,160,67,.22)}",
					".dsa-blank{flex:1 1 auto;min-width:0;margin-right:24px;border-bottom:1px dashed var(--dsw-alias-border-l2)}",
					// 输入框别顶到启用区：命令行给它留 ~180px、文件行（三颗片）留 ~380px。
					// 命令面下排比原来多一格（内容绑定片在档位片左边），给条件框留的余量跟着加宽；
					// 不加宽的话长命令会在片前被截，用户看不到自己写的后半截。
					".dsa-sentBottom.is-command .dsa-blank{max-width:calc(100% - 380px)}",
					".dsa-sentBottom.is-file .dsa-blank{max-width:calc(100% - 440px)}",
					// 工具／网络／敏感面也同样要给动作片留位：只给命令面留过，这三面的片被挤到下一行。
					".dsa-sentBottom.is-tool .dsa-blank,.dsa-sentBottom.is-network .dsa-blank,.dsa-sentBottom.is-sensitive .dsa-blank{max-width:calc(100% - 260px)}",
					".dsa-blank>*{width:100%}",
					".dsa-blank input{height:30px;font-size:13px;padding:0 10px}",
					// 预设行的条件列：说明文字，不是可编辑的匹配式——不给输入框那种「能改」的暗示。
					".dsa-sentNote{display:block;min-width:0;padding:2px 0;font-size:12px;line-height:1.45;color:" + mute + ";white-space:nowrap;overflow:hidden;text-overflow:ellipsis}",
					// 文件预设行的路径说明要能看全（~/.ssh ~/.gnupg …），不截成省略号。
					".dsa-sentNote.is-wrap{white-space:normal;overflow:visible;text-overflow:clip}",
					".dsa-sentOps{align-items:center;gap:6px;display:flex;flex-wrap:wrap;justify-content:flex-end;padding-right:0;padding-left:4px;margin-left:auto;flex:none}",
					// 规则条目这一行：开关画小了，三颗动作片跟着收一档，字与图标一起缩，别让开关显得孤零零。
					".dsa-sentOps .dsa-pill{gap:5px;height:22px;padding:0 7px 0 8px}",
					".dsa-sentOps .dsa-pill-text,.dsa-sentOps .dsa-pill-op{font-size:12px}",
					".dsa-sentOps .dsa-pillIcon svg{width:12px;height:12px}",
					".dsa-sentWhy{min-width:0;font-family:var(--dsw-font-markdown-code-block,ui-monospace,monospace);font-size:13px;line-height:1.6;color:" + mute + ";white-space:nowrap;overflow:hidden;text-overflow:ellipsis}",
					".dsa-sentBtns{align-items:center;justify-content:flex-end;gap:6px;display:flex;flex:none}",
					// 启用开关：一颗有边框的胶囊按钮，白底、字不换行。别塞进 26×26 的图标钮里。
					// 启用档位统一用一颗浅蓝开关（规则行与敏感信息同一形状）；轨道收起时是浅灰。
					".dsa-rowEnable{display:inline-flex;align-items:center;gap:6px;flex:none}",
					".dsa-rowEnableLabel{font-size:13px;color:" + mute + ";white-space:nowrap}",
					// 兜底行固定末位的标记（没有删除入口、没有拖动把手）。
					".dsa-rowFixed{font-size:13px;padding:2px 7px;border-radius:999px;border:1px dashed " + mute + ";color:" + mute + ";white-space:nowrap}",
					// 可降档那一格：和「固定末位」同一形状，但它是能点的——开着是实心，关掉是虚线。
					".dsa-rowDown{cursor:pointer;font:inherit;font-size:13px;background:transparent}",
					".dsa-rowDown:not(.is-off){border-style:solid;color:var(--dsw-alias-text-brand,#4f46e5);border-color:currentColor}",
					".dsa-rowDown.is-off{opacity:.75}",
					// transform 也走过渡：让位靠位移表达，过渡负责把「换位」补成滑动。
					// 曲线先快后缓，跟手一点；180ms 太长会显得拖泥带水。
					".dsa-sent{transition:background .12s ease,opacity .12s ease,border-color .12s ease,transform .18s cubic-bezier(.2,.7,.3,1)}",
					// 被拖的那一行必须**没有**过渡：它要贴着指针走，带 180ms 尾巴就成了「拖着拖着追不上」。
					// 抬到上层＋描一圈品牌色：滑动时压在别的行上面，才看得出是谁在动。
					// 不投影分层（规矩），用 outline：不占布局，也不改行高。
					".dsa-sent.is-dragging{transition:none;position:relative;z-index:3;opacity:.96;outline:1px solid var(--dsw-alias-border-brand,#6366f1);outline-offset:-1px;cursor:grabbing}",
					// touch-action 关掉：不然触屏上按住把手是滚动页面，不是拖行。
					".dsa-drag{cursor:grab;touch-action:none;user-select:none}",
					".dsa-grip,.dsa-trash{display:inline-flex;align-items:center;justify-content:center;line-height:0}",
					// 宽度跟随文字：固定 26px 时「显示」「回写开」会被挤成竖排（真机截图投诉）。
					".dsa-iconBtn{width:auto;min-width:26px;height:26px;padding:0 8px;border-radius:7px;border:1px solid transparent;background:transparent;cursor:pointer;font-size:13px;white-space:nowrap;color:" + mute + "}",
					// 图标钮定宽 26：宽度跟着图标走（12px 与 14px）会让两个按钮宽度不同，
					// 中间那 6px 空隙看上去就一边宽一边窄。定宽、图标居中，三颗才等距。
					".dsa-iconBtn.dsa-drag,.dsa-iconBtn.is-danger{width:26px;min-width:26px;padding:0;display:inline-flex;align-items:center;justify-content:center}",
					".dsa-iconBtn:hover:not(:disabled){background:" + chip + ";color:var(--dsw-alias-label-primary)}",
					".dsa-iconBtn:disabled{opacity:.3;cursor:default}",
					".dsa-iconBtn.is-danger:hover:not(:disabled){color:var(--dsw-alias-state-error-primary,#f85149)}",
					".dsa-lock{font-size:12px;line-height:1;color:" + mute + "}",
					// 动作片：整片按动作着色
					".dsa-pill{display:inline-flex;align-items:center;gap:5px;height:26px;padding:0 8px 0 9px;border-radius:999px;border:1px solid var(--dsw-alias-border-l2);background:var(--dsw-alias-bg-layer-1);font:inherit;color:inherit}",
					".dsa-pill.is-disabled{opacity:.72}",
					".dsa-pill.is-picker{cursor:pointer;text-align:left}",
					// 单动作片（不带操作名）统一最小宽度：AI 不会比「人工」窄一截。
					".dsa-pill.is-solo{min-width:78px;justify-content:center}",
					".dsa-pill-op{font-size:13px;font-weight:600;color:var(--dsw-alias-label-secondary)}",
					".dsa-dot{width:7px;height:7px;border-radius:999px;flex:none;background:" + mute + "}",
					".dsa-pillIcon{display:inline-flex;align-items:center;justify-content:center;flex:none;color:" + mute + "}",
					".dsa-pill.t-release .dsa-dot,.dsa-dot.dot-release{background:var(--dsw-alias-state-success-primary,#2ea043)}",
					
					".dsa-pill.t-ask .dsa-dot,.dsa-dot.dot-ask{background:var(--dsw-alias-state-warning-primary,#d29922)}",
					
					".dsa-pill.t-deny .dsa-dot,.dsa-dot.dot-deny{background:var(--dsw-alias-state-error-primary,#f85149)}",
					".dsa-pill.t-ai .dsa-dot,.dsa-dot.dot-ai{background:#6366F1}",
					".dsa-sent.is-off{opacity:.56}",
					// 列表自滚：几十条时不把整张设置页撑到几屏长，操作条永远在原地。
					".dsa-secretList{display:flex;flex-direction:column;gap:6px;margin-top:6px;max-height:440px;overflow-y:auto;overscroll-behavior:contain}",
					".dsa-secret{display:flex;align-items:center;gap:8px;flex-wrap:nowrap;cursor:pointer}",
					// 选中态：与规则表同一套（左侧一道竖高亮＋淡底），整行可点，不再有勾选框。
					".dsa-secret.is-picked{box-shadow:inset 3px 0 0 rgba(56,139,253,.85);background:rgba(56,139,253,.06)}",
					".dsa-secretToken{font-size:13px;font-weight:650;color:var(--dsw-alias-label-primary);white-space:nowrap}",
					".dsa-secretLabel{font-size:13px;color:var(--dsw-alias-label-secondary);white-space:nowrap}",
					// 分类列只画第一段，其余折成角标；「未分类」比正常标签再淡一档，
					// 让它一眼看出来是「还没归过」而不是一个真的分类名。
					".dsa-secretLabel.is-none{color:" + mute + ";opacity:.72;font-style:italic}",
					".dsa-secretLabelMore{margin-left:4px;padding:1px 4px;border-radius:5px;background:" + chip + ";font-size:12px;line-height:1.3;color:" + mute + "}",
					".dsa-secretPlain{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:13px;color:var(--dsw-alias-label-primary)}",
					".dsa-secretMeta{font-size:12px;color:var(--dsw-alias-label-secondary);white-space:nowrap}",
					".dsa-secretRestore{display:inline-flex;align-items:center;gap:6px;flex:none}",
					".dsa-secretRestoreLabel{font-size:13px;color:" + mute + ";white-space:nowrap}",
					// A13：手填签发的面板已移除——证由写盘那一刻的询问自己签，样式一并删干净。
					".dsa-secretFoot{display:flex;align-items:center;gap:8px;justify-content:flex-end;margin-top:6px;flex-wrap:wrap}",
					// 已标误报：折叠区。头一行是按钮，展开才画清单——它是记录，不该占着正表的位置。
					".dsa-secretIgnored{margin-top:8px;border-top:1px solid " + line + ";padding-top:6px}",
					".dsa-secretIgnoredHead{display:flex;align-items:center;gap:8px;width:100%;padding:4px 2px;border:0;background:transparent;cursor:pointer;font:inherit;font-size:13px;color:" + mute + "}",
					".dsa-secretIgnoredHead:hover{color:var(--dsw-alias-label-primary)}",
					".dsa-secretIgnoredHint{margin-left:auto;font-size:12px}",
					".dsa-secretIgnoredList{display:flex;flex-direction:column;gap:6px;margin-top:4px}",
					// 误报那颗按钮比 ✕ 轻、比「显示」重：它改的是判据，不是映射。
					".dsa-iconBtn.is-false{color:var(--dsw-alias-state-warning-primary,#d29922)}",
					// 筛选行：搜索框、分类、添加按钮、计数。没有独立的添加面板了——
					// 同一个框打字即筛，够长就点添加；分类按钮管「新加的那条按什么算」。
					".dsa-secretPicks{display:flex;align-items:center;gap:8px;justify-content:flex-start;margin-top:6px;flex-wrap:wrap}",
					".dsa-secretSearch{flex:1 1 auto;min-width:0;height:30px;padding:0 10px;border-radius:8px;border:1px solid " + line + ";background:var(--dsw-alias-bg-layer-1);color:var(--dsw-alias-label-primary);font-family:inherit;font-size:14px;line-height:1.4;outline:none}",
					".dsa-secretSearch:focus{border-color:rgba(56,139,253,.55)}",
					// 「自己写一个分类」：原地把那个按钮换成输入框，宽度相当，不撑出新的一行。
					".dsa-secretLabelInput{flex:none;width:132px;height:28px;padding:0 9px;border-radius:8px;border:1px solid rgba(56,139,253,.55);background:var(--dsw-alias-bg-layer-1);color:var(--dsw-alias-label-primary);font-family:inherit;font-size:13px;outline:none}",
					// 分类选择器：跟搜索框同高同圆角，实线边框；「分类」两字作前缀，值用主色。
					// 不是动作胶囊——分类没有「档位」，不该长成有彩点的那种控件。
					".dsa-catCell{position:relative;display:inline-flex;flex:none}",
					".dsa-cat{display:inline-flex;align-items:center;gap:6px;height:28px;padding:0 9px 0 10px;border-radius:8px;border:1px solid " + line + ";background:var(--dsw-alias-bg-layer-1);font:inherit;color:inherit;white-space:nowrap;cursor:pointer}",
					".dsa-cat:hover{border-color:" + frame + "}",
					".dsa-cat.is-open{border-color:var(--dsw-alias-border-brand,#6366f1)}",
					".dsa-catKey{font-size:12px;color:" + mute + "}",
					".dsa-catVal{font-size:13px;font-weight:600;color:var(--dsw-alias-label-primary)}",
					".dsa-catVal.is-none{font-weight:400;color:" + mute + ";font-style:italic}",
					".dsa-catCaret{font-size:9px;line-height:1;color:" + mute + "}",
					// 菜单贴着按钮右缘往左展开：按钮在工具条偏右，向右展开会顶出边界。
					// 条目多（十几个类型）时限高自滚，不把整页顶走。
					".dsa-catMenu{position:absolute;top:calc(100% + 4px);right:0;z-index:9;display:flex;flex-direction:column;gap:1px;padding:4px;min-width:100%;max-height:272px;overflow-y:auto;overscroll-behavior:contain;border:1px solid " + frame + ";border-radius:10px;background:var(--dsw-alias-bg-layer-1)}",
					".dsa-catItem{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:6px 9px;border:0;border-radius:6px;background:transparent;font:inherit;font-size:13px;color:var(--dsw-alias-label-primary);text-align:left;white-space:nowrap;cursor:pointer}",
					".dsa-catItem:hover{background:" + chip + "}",
					".dsa-catItem.is-current{font-weight:650}",
					".dsa-catCheck{font-size:12px;line-height:1;color:var(--dsw-alias-border-brand,#6366f1)}",
					".dsa-secretAddError{flex:1 1 100%;font-size:13px;color:var(--dsw-alias-state-error-primary,#f85149)}",
					// 刚登记的那条：淡底标一下，下一次操作就没了。
					".dsa-secret.is-just-added{background:rgba(56,139,253,.13)}",
					
					".dsa-pill.t-silent{background:transparent;border-style:dashed}",
					// 动作名统一占位：「AI」与「人工」同宽，片子不会因为字少就窄一截。
					".dsa-pill-text{display:inline-block;min-width:2.3em;text-align:center;font-size:13px;font-weight:650;color:var(--dsw-alias-label-primary)}",
					// 文件行的短片：字与彩点贴紧、内边距收窄（「写」与「允」中间不再空一大截）。
					".dsa-pill.is-compact{gap:4px;padding:0 6px 0 8px}",
					".dsa-pill.is-compact .dsa-pill-text{min-width:0;text-align:left}",
					".dsa-pill-caret{font-size:9px;line-height:1;color:" + mute + "}",
					".dsa-pill.is-picker:hover{border-color:" + frame + "}",
					".dsa-pill.is-picker[aria-expanded='true']{border-color:var(--dsw-alias-border-brand,#6366f1)}",
					// 动作片的下拉：浮层贴在片子正下方，宽度不小于片子；分层靠 l3 边框＋实底，不靠投影。
					".dsa-pillCell{position:relative;display:inline-flex}",
					".dsa-menu{position:absolute;top:calc(100% + 4px);right:0;z-index:8;min-width:100%;flex-direction:column;gap:1px;padding:3px;border:1px solid " + frame + ";border-radius:12px;background:var(--dsw-alias-bg-layer-1);display:flex}",
					// 行表自滚（overflow-y:auto）会裁掉向下弹的浮层：靠底部的行由 onToggle 量过空间，
					// 不够就翻到上方。这里沿同一套样式，只把锚点从顶边换到底边。
					".dsa-menu.is-up{top:auto;bottom:calc(100% + 4px)}",
					".dsa-menu.is-compact{width:auto;min-width:118px;box-sizing:border-box}",
					".dsa-menu.is-compact .dsa-menuItem{padding:0 8px}",
					// 菜单项：字族显式给，不吃宿主在浮层上的默认（实测掉成衬线体、字号也偏大）；
					// 文字居中——菜单宽由片子决定，左对齐会看着歪。
					".dsa-menuItem{align-items:center;justify-content:center;gap:6px;width:100%;height:26px;padding:0 10px;border:1px solid transparent;border-radius:8px;background:transparent;cursor:pointer;font-family:var(--dsw-alias-font-family,system-ui,-apple-system,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif);font-size:13px;font-weight:500;line-height:1.4;color:var(--dsw-alias-label-primary);white-space:nowrap;text-align:center;display:flex}",
					".dsa-menuItem:hover{border-color:" + edge + ";background:var(--dsa-row)}",
					".dsa-menuItem.is-current{border-color:" + frame + ";background:var(--dsa-row)}",
					".dsa-menuCheck{font-size:11px;line-height:1;opacity:.85}",
					".dsa-warn{margin-top:10px;padding:10px 12px;border-radius:10px;font-size:13px;line-height:1.7;color:var(--dsw-alias-state-warning-primary,#d29922);background:rgba(210,153,34,.1)}",
					// 审计中心（同一套字阶，判定记录是卡内小节，不是第二张卡）
					".dsa-audit{display:flex;flex-direction:column;gap:10px}",
					".dsa-auditHead{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-top:14px}",
					".dsa-auditTitle{display:flex;align-items:center;gap:8px;font-size:14px;font-weight:700;letter-spacing:.02em;color:var(--dsw-alias-label-primary)}",
					".dsa-auditBtns{display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end}",
					// 四个工具动作要有按钮形：纯白文字看不出是可点的控件（真机截图投诉）。
					".dsa-auditBtns>*{border:1px solid " + edge + "!important;border-radius:999px!important;background:var(--dsw-alias-bg-layer-1)!important;padding:3px 12px!important;font-size:13px!important;line-height:1.6!important;color:var(--dsw-alias-label-secondary)!important;cursor:pointer}",
					".dsa-auditBtns>*:hover{border-color:var(--dsw-alias-border-brand,#6366f1)!important;color:var(--dsw-alias-label-primary)!important}",
					".dsa-auditBtns>*:disabled{opacity:.55;cursor:default}",
					".dsa-auditBar{display:flex;align-items:center;gap:10px;flex-wrap:wrap}",
					// 会话标签是两行：外面竖排，每行自己横排。搜索框的 flex 上限因此落在实际的
					// 那一行里，不会被拉成一行高（踩过：直接竖排时它被拉到 260px 高）。
					".dsa-auditBarStacked{flex-direction:column;align-items:stretch;gap:8px}",
					".dsa-auditBarRow{display:flex;align-items:center;gap:10px;flex-wrap:wrap}",
					".dsa-filterSelect{height:32px;padding:0 10px;border-radius:8px;font-size:14px;color:var(--dsw-alias-label-primary);background:" + fill + ";border:1px solid " + edge + "}",
					".dsa-sessionPicker{position:relative;margin-left:auto;flex:0 0 auto}",
					// 触发器自己写死胶囊：宿主 Button 的 ghost 变体在实机是纯文字，预览不是。
					".dsa-sessionTrigger{appearance:none;box-sizing:border-box;height:28px;padding:2px 12px;border:1px solid " + edge + ";border-radius:999px;background:var(--dsw-alias-bg-layer-3);color:var(--dsw-alias-label-secondary);font-size:13px;line-height:1;display:inline-flex;align-items:center;gap:6px;cursor:pointer;white-space:nowrap}",
					".dsa-sessionTrigger:hover{background:" + chip + "}",
					".dsa-sessionCaret{font-size:10px;color:var(--dsw-alias-label-tertiary)}",
					// 菜单贴着触发器浮出、按内容收窄；筛选行原地不动，不腾空档。
					// 底色用 layer-3（卡面）而不是 layer-2（行底），免得展开又是一块灰。
					".dsa-sessionMenu{position:absolute;right:0;top:calc(100% + 4px);z-index:30;min-width:0;width:max-content;max-width:180px;max-height:280px;overflow:auto;padding:4px;border:1px solid " + line + ";border-radius:8px;background:var(--dsw-alias-bg-layer-3)}",
					".dsa-sessionItem{display:flex;align-items:center;gap:8px;width:100%;padding:6px 8px;border:0;border-radius:6px;background:transparent;color:var(--dsw-alias-label-primary);font-size:13px;text-align:left;cursor:pointer;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}",
					".dsa-sessionCount{margin-left:auto;font-size:11px;color:var(--dsw-alias-label-tertiary)}",
					".dsa-sessionEmpty{padding:5px 8px;font-size:12px;color:var(--dsw-alias-label-tertiary)}",
					".dsa-sessionItem:hover,.dsa-sessionItem.on{background:" + chip + "}",
					// 模型那一栏要撑满控件列，不然选项是宿主给的长名字，窄一条看着就像没填。
					".dsa-modelSelect{width:100%;min-width:250px;max-width:340px}",
					".dsa-toggles{display:inline-flex;align-items:center;gap:12px;flex-wrap:wrap}",
					".dsa-toggle{display:inline-flex;align-items:center;gap:6px;cursor:pointer}",
					".dsa-toggleText{font-size:13px;color:var(--dsw-alias-label-secondary);white-space:nowrap}",
					".dsa-summaryBand{padding:8px 12px;border-radius:10px;background:var(--dsa-row);border:1px solid " + edge + ";font-size:13px;line-height:1.7;color:" + mute + "}",
					".dsa-entries{display:flex;flex-direction:column;gap:8px;max-height:520px;overflow-y:auto}",
					".dsa-entry{flex-direction:column;align-items:stretch;gap:4px;padding:10px 12px;box-shadow:inset 3px 0 0 var(--dsw-alias-border-l2)}",
					".dsa-entry.tone-allow{box-shadow:inset 3px 0 0 var(--dsw-alias-state-success-primary,#2ea043)}",
					".dsa-entry.tone-ask{box-shadow:inset 3px 0 0 var(--dsw-alias-state-warning-primary,#d29922)}",
					".dsa-entry.tone-deny{box-shadow:inset 3px 0 0 var(--dsw-alias-state-error-primary,#f85149)}",
					".dsa-entryHead{display:flex;align-items:center;gap:8px}",
					// `flex:none` ＋ `white-space:nowrap`：chip 在 flex 行里默认可压缩、可折行，
					// 空间一紧就被压成「信／息」竖排两行。徽标是一个整体，不许被挤也不许断字，
					// 空间不够让给旁边的文字（那边本来就有 overflow-wrap 兜着）。
					".dsa-chip{display:inline-flex;align-items:center;flex:none;white-space:nowrap;font-size:12px;font-weight:650;line-height:1.4;padding:1px 7px;border-radius:999px;color:var(--dsw-alias-label-primary)}",
					".dsa-chip.t-allow{background:rgba(46,160,67,.16)}",
					".dsa-chip.t-ask{background:rgba(210,153,34,.16)}",
					".dsa-chip.t-deny{background:rgba(248,81,73,.16)}",
					".dsa-chip.t-silent{background:" + chip + "}",
					".dsa-entryCategory{font-size:12px;color:var(--dsw-alias-label-secondary)}",
					// 第一行只留结果／事件类型／编号／时间；判定阶段、规则来源、命中规则、规则结果在下面单独一条。
					// 判定阶段与规则来源是封好的小胶囊；命中规则与规则结果保持文字，长短不定，不拿底色压。
					".dsa-entryDetail{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-top:8px;padding:6px 9px;border-left:3px solid " + edge + ";border-radius:0 7px 7px 0;background:var(--dsw-alias-bg-layer-1)}",
					".dsa-entry.tone-allow .dsa-entryDetail{border-left-color:var(--dsw-alias-state-success-primary,#2ea043);background:rgba(46,160,67,.06)}",
					".dsa-entry.tone-ask .dsa-entryDetail{border-left-color:var(--dsw-alias-state-warning-primary,#d29922);background:rgba(210,153,34,.06)}",
					".dsa-entry.tone-deny .dsa-entryDetail{border-left-color:var(--dsw-alias-state-error-primary,#f85149);background:rgba(248,81,73,.06)}",
					".dsa-entryDetailLabel{font-size:11px;color:" + mute + "}",
					".dsa-entryDetailBadge{display:inline-flex;align-items:center;height:20px;padding:0 6px;border-radius:5px;font-size:11px;font-weight:650;background:" + chip + ";color:var(--dsw-alias-label-primary)}",
					".dsa-entry.tone-allow .dsa-entryDetailBadge{background:rgba(46,160,67,.16)}",
					".dsa-entry.tone-ask .dsa-entryDetailBadge{background:rgba(210,153,34,.16)}",
					".dsa-entry.tone-deny .dsa-entryDetailBadge{background:rgba(248,81,73,.16)}",
					".dsa-entryDetailTool{font-family:var(--dsw-font-markdown-code-block,ui-monospace,monospace);font-size:11px;font-weight:650;line-height:1.5;color:" + mute + ";white-space:nowrap}",
					".dsa-entryDetailValue{font-size:11px;color:var(--dsw-alias-label-primary)}",
					".dsa-entryDetailSep{font-size:11px;color:" + edge + "}",
					// 编号跟在事件类型后面，时间仍靠最右；窄下来先收编号，不挤掉结果与时间。
					".dsa-entryCall{display:inline-flex;align-items:center;min-width:0;max-width:352px;height:23px;padding-left:7px;border:1px solid " + edge + ";border-radius:7px;background:var(--dsw-alias-bg-layer-1);color:" + mute + ";font-size:11px;flex:0 1 auto}",
					".dsa-callKey{flex:none;color:" + mute + ";font-size:11px;line-height:1;letter-spacing:.02em}",
					".dsa-callId{min-width:0;margin-left:4px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:" + mute + ";font-family:var(--dsw-font-markdown-code-block,ui-monospace,monospace);font-size:11px;line-height:1;letter-spacing:-.01em}",
					".dsa-callCopy{flex:none;height:21px;margin-left:4px;padding:0 6px;border:0;border-left:1px solid " + edge + ";background:transparent;color:" + mute + ";font-family:inherit;font-size:10px;line-height:1.4;cursor:pointer;white-space:nowrap}",
					".dsa-callCopy:hover{color:var(--dsw-alias-label-primary)}",
					".dsa-entryCall.is-done .dsa-callCopy{color:var(--dsw-alias-state-success-primary,#2ea043)}",
					".dsa-entryTime{font-size:12px;color:" + mute + ";flex:none;margin-left:auto}",
					// 命令块只剩正文：工具名与「全文」已并进上面的详情条，不再单独占一条头条。
					// 描边与灰底二选一，只留底色，否则一个视野里同时有边界、色条、虚线三种线条。
					// 底部留白放在块上、不放在正文里：overflow:hidden 裁的是 padding box，
					// 正文自己的 padding-bottom 会把第三行的上半截留在裁剪线以内（截图里那半截字）。
					".dsa-cmd{display:flex;flex-direction:column;border-radius:8px;padding-bottom:6px;background:rgba(127,127,127,.07)}",
					".dsa-cmdBody{position:relative;padding:6px 9px 0;font-family:var(--dsw-font-markdown-code-block,ui-monospace,monospace);font-size:12.5px;font-weight:500;line-height:1.55;color:var(--dsw-alias-label-primary);white-space:pre-wrap;overflow-wrap:anywhere;max-height:3.1em;overflow:hidden}",
					// 截断处从文字本身淡出：容器没有底色，遮罩只削字的 alpha，块底、圆角、边框一律不动。
					// 用像素不用百分比——卡宽随窗口变，百分比会让窄窗淡出一大片、宽窗几乎没有。
					".dsa-cmdBody.is-clip{-webkit-mask-image:linear-gradient(to right,black calc(100% - 120px),transparent calc(100% - 6px));mask-image:linear-gradient(to right,black calc(100% - 120px),transparent calc(100% - 6px))}",
					// 展开后不再封顶，但也不许一张卡撑满一屏：块内滚动，位置与字号都不跳。
					".dsa-cmd.is-open .dsa-cmdBody{max-height:210px;overflow:auto}",
					".dsa-cmdMore{margin-left:auto;flex:none;font-family:inherit;font-size:11.5px;font-weight:600;line-height:1.4;color:" + mute + ";background:none;border:0;padding:0;cursor:pointer}",
					".dsa-cmdMore:hover{color:var(--dsw-alias-label-primary)}",
					// 评语行：标签定宽不吃缩、句子吃满剩余，长句在第二行与首行文字对齐（不缩到标签下）。
					".dsa-entrySummary{display:flex;align-items:baseline;gap:8px;min-width:0;font-size:13px;line-height:1.55;color:var(--dsw-alias-label-primary)}",
					".dsa-aiTag{flex:none;display:inline-flex;align-items:center;font-size:11px;font-weight:650;line-height:1.4;padding:1px 6px;border-radius:999px;background:rgba(127,127,127,.14);color:var(--dsw-alias-label-secondary);transform:translateY(-1px)}",
					".dsa-entrySummaryText{min-width:0;overflow-wrap:anywhere}",
					// 同一次调用后续发生的行（命中／答复／结果）：折在卡里，缩一号字、按时间正序。
					".dsa-entryMore{display:flex;flex-direction:column;gap:4px;margin-top:6px;padding-top:6px;border-top:1px dashed " + edge + "}",
					".dsa-entrySub{display:flex;align-items:baseline;gap:8px;min-width:0}",
					".dsa-entrySubText{font-size:12px;line-height:1.5;color:var(--dsw-alias-label-secondary);overflow-wrap:anywhere}",
					".dsa-entryReason .dsa-entrySubText{color:var(--dsw-alias-label-primary)}",
					// 命令结果按钮贴在最后一条子行右端：与那行同一条水平线、同一副「胶囊」形状
					// （allow 那种浅底圆角），一眼看得出是能点的地方，不是一行说明文字。
					".dsa-resultSlot{margin-left:auto;flex:none;display:inline-flex;align-items:center;gap:8px}",
					// 文字链，不再是绿胶囊：同一行左边已经有一枚 allow 胶囊，右边再来一颗同色同形，
					// 一眼分不清哪个是状态、哪个能点。形状改由字重和悬停色表态。
					".dsa-resultBtn{flex:none;font-family:inherit;font-size:11.5px;font-weight:600;line-height:1.4;color:" + mute + ";background:none;border:0;padding:0;cursor:pointer;white-space:nowrap}",
					".dsa-resultBtn:hover{color:var(--dsw-alias-label-primary)}",
					".dsa-resultBtn.is-failed{color:rgba(248,81,73,.9)}",
					".dsa-entrySub.is-tail{justify-content:flex-end}",
					// 审计卡上的「放行／修改」入口：折叠态只有一颗按钮，展开后才是风险说明＋三档。
					// 它和「命令结果」同占一个右对齐槽（见 tailSlot），不再单独占一行。
					".dsa-ruleBtn{display:inline-flex;align-items:center;font-family:inherit;font-size:13px;font-weight:650;line-height:1.4;padding:2px 9px;border-radius:999px;border:0;background:rgba(56,139,253,.16);color:var(--dsw-alias-label-primary);cursor:pointer;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}",
					".dsa-ruleBtn:hover{background:rgba(56,139,253,.26)}",
					".dsa-ruleSaved{font-size:13px;font-weight:650;color:var(--dsw-alias-label-secondary)}",
					".dsa-rulePanel{margin-top:6px;padding:10px 12px;border:1px solid " + line + ";border-radius:10px;background:rgba(56,139,253,.05)}",
					".dsa-ruleRisk{font-size:13px;line-height:1.7;color:var(--dsw-alias-label-secondary)}",
					// 末句「请认真识别。」加重：灰字一整段里，人只会扫过去。
					".dsa-ruleRisk strong{font-weight:650;color:var(--dsw-alias-label-primary)}",
					".dsa-ruleTiers{display:flex;gap:8px;margin-top:8px;flex-wrap:wrap}",
					".dsa-ruleTier{display:flex;flex-direction:column;align-items:flex-start;gap:3px;min-width:152px;max-width:280px;padding:8px 12px;border-radius:12px;border:1px solid " + edge + ";background:transparent;color:var(--dsw-alias-label-secondary);cursor:pointer;font-family:inherit;text-align:left}",
					// 审计卡的「允许／交 AI／拒绝」只有一行字，不该穿脚本面板那套三行大按钮：
					// 竖排＋152px 底宽把它撑成图里那种又宽又高的选项片。这里收成单行胶囊。
					".dsa-ruleTier.is-slim{flex-direction:row;align-items:center;justify-content:center;min-width:0;max-width:none;padding:5px 14px;border-radius:9px;font-size:13px;font-weight:600}",
					".dsa-ruleTier.is-on{border-color:transparent;background:rgba(56,139,253,.22);color:var(--dsw-alias-label-primary)}",
					".dsa-ruleTierName{font-size:12px;font-weight:600;line-height:1.3}",
					".dsa-ruleTierCmd{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;line-height:1.5;padding:1px 6px;border-radius:6px;background:rgba(127,127,127,.14);color:var(--dsw-alias-label-primary);max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}",
					".dsa-ruleTierHint{font-size:11px;line-height:1.3;opacity:.7}",
					".dsa-ruleFoot{display:flex;gap:8px;align-items:center;margin-top:8px}",
					".dsa-ruleError{font-size:13px;line-height:1.5;margin-top:6px;color:var(--dsw-alias-label-secondary)}",
					// 结果块：一道 2px 竖线＋白底，读作「对上面那条命令的返回」。
					// 底色比命令块白一档（命令块是灰的 #EFEFEF 一档）：命令是「谁让干什么」，
					// 返回是「宿主说了什么」，两者不能糊成同一块灰。
					".dsa-result{margin:4px 0 0 2px;padding:7px 10px 8px;border-left:2px solid " + edge + ";border-radius:0 8px 8px 0;background:#fff}",
					"body[data-ds-dark-theme] .dsa-result{background:rgba(255,255,255,.06)}",
					".dsa-result.is-failed{border-left-color:rgba(248,81,73,.55)}",
					".dsa-resultHead{display:flex;align-items:baseline;gap:8px;font-size:11px;font-weight:650;line-height:1.6;color:" + mute + "}",
					".dsa-result.is-failed .dsa-resultHead{color:rgba(248,81,73,.9)}",
					".dsa-resultStat{font-weight:500}",
					".dsa-resultText{font-family:var(--dsw-font-markdown-code-block,ui-monospace,monospace);font-size:12.5px;font-weight:500;line-height:1.55;color:var(--dsw-alias-label-primary);white-space:pre-wrap;overflow-wrap:anywhere;max-height:360px;overflow:auto}",
					".dsa-pager{display:flex;align-items:center;justify-content:flex-end;gap:10px;padding-top:2px}",
					".dsa-pagerInfo{font-size:13px;color:" + mute + "}",
			].join("");
		}

		function settingsStylesheet(name) {
			const doc = globalThis.document;
			if (doc == null)
				return () => { };
			const id = name ?? "dsh-auto-approval-frame/settings";
			for (const existing of doc.querySelectorAll("style[data-plugin]")) {
				if (existing.getAttribute("data-plugin-css") === id) existing.remove();
			}
			const style = doc.createElement("style");
			style.setAttribute("data-plugin", "dsh-auto-approval-frame");
			style.setAttribute("data-plugin-css", id);
			style.textContent = settingsCss();
			doc.head?.appendChild(style);
			return () => style.remove();
		}

		function draftOf(value) {
			const draft = {};
			for (const field of FIELDS) {
				const raw = value?.[field.key];
				const fallback = DEFAULTS[field.key];
				if (field.type === "list" || field.type === "rules" || field.type === "presetPicker")
					draft[field.key] = Array.isArray(raw) ? [...raw] : (Array.isArray(fallback) ? [...fallback] : []);
				else if (field.type === "number") draft[field.key] = Number.isFinite(raw) ? raw : fallback;
				// 缺键时跟 opsFrom 一样问 DEFAULTS：不然旧配置里没写过的新开关会被
				// 草稿当成 false、又和 DEFAULTS 的 true 比出一条假的「待保存」。
				else if (field.type === "switch") draft[field.key] = raw === undefined ? fallback === true : raw === true;
				else draft[field.key] = typeof raw === "string" && raw !== "" ? raw : (typeof fallback === "string" ? fallback : "");
			}
			return draft;
		}

		/** One stored row, whatever shape it arrived in (string / ops-era object / per-op). */
		function rowOf(raw, plane) {
			let source = raw;
			if (typeof raw === "string") {
				// 与宿主同一套词：permit＝允许（release）、block＝拒绝，其余同义词走 FOLD_ACTION。
				const matched = RULE_VERB.exec(raw);
				source = {
					action: matched === null ? "deny" : matched[1].toLowerCase(),
					match: matched === null ? raw : matched[2],
				};
			}
			const match = String(source?.match ?? source?.pattern ?? "");
			if (plane !== "file") {
				const folded = ACTION_META[FOLD_ACTION[source?.action] ?? source?.action] !== undefined
					? (FOLD_ACTION[source?.action] ?? source.action) : "ask";
				const row = {
					action: folded,
					match,
					// 检测规则的两枚随行字段：preset＝它盖住哪条预设形状；enabled=false＝这行不表态。
					preset: String(source?.preset ?? ""),
					label: String(source?.label ?? ""),
					// 命令面一行一条命令，说明从宿主那一行走（`note`），不再拿 match 冒充。
					note: String(source?.note ?? ""),
					enabled: source?.enabled !== false,
					removed: source?.removed === true,
					// 可降档这一格：出厂标了才显示、才能改；关了之后仍带着出厂基准，
					// 页面据此还画得出那一格（否则关一次就再也点不回来）。
					// 读态区分「显式关」与「缺省」：恢复时 valueOf 只抹掉关态字段、不写 downgradable:true，
					// 盘上只剩 {downgradableFloor:true}。若按 ===true 读，缺省＝false，页面永远显示
					// 「已关闭降档」，再也点不回来。故：显式 false 才是关；有出厂基准且未显式关＝开出。
					downgradable: source?.downgradable === false
						? false
						: source?.downgradableFloor === true,
					downgradableFloor: source?.downgradableFloor === true,
					// 内容绑定：有 hash 才算数（半个指纹比不出结果，只会在判定时静默失效）。
					bind: (source?.bind !== null && typeof source?.bind === "object"
						&& String(source.bind.hash ?? "").trim() !== "")
						? { path: String(source.bind.path ?? ""), hash: String(source.bind.hash).trim() }
						: undefined,
				};
				// 网络面逐格读；显式空串（不表态）不能被整行档填回去。老配置只有 action
				// 时五格折成同一档，判定层也是这么读的，两边口径保持一致。
				if (plane === "network") {
					const declared = NETWORK_OPS.some(op => Object.hasOwn(source ?? {}, op));
					for (const op of NETWORK_OPS) {
						const raw = source?.[op];
						row[op] = Object.hasOwn(source ?? {}, op)
							? (ACTION_META[FOLD_ACTION[raw] ?? raw] !== undefined ? (FOLD_ACTION[raw] ?? raw) : "")
							: (declared ? "" : folded);
					}
				}
				return row;
			}
			const folded = ACTION_META[FOLD_ACTION[source?.action] ?? source?.action] !== undefined
				? (FOLD_ACTION[source?.action] ?? source.action) : "";
			const legacyOps = Array.isArray(source?.ops) ? source.ops : [];
			const covers = op => folded !== "" && (legacyOps.length === 0 || legacyOps.includes("all") || legacyOps.includes(op));
			const opAction = op => (ACTION_META[FOLD_ACTION[source?.[op]] ?? source?.[op]] !== undefined
				? (FOLD_ACTION[source?.[op]] ?? source[op]) : covers(op) ? folded : "");
			const ops = { read: opAction("read"), write: opAction("write"), delete: opAction("delete") };
			// 预设行的档位是**一条**（事实层只认这一条），不是读／写／删三格：
			// 旧草稿里可能只剩三格，就按最严的那一格折成一条，免得页面显示成「不表态」。
			const preset = String(source?.preset ?? "");
			const action = folded !== "" ? folded
				: (preset === "" ? "" : ACTION_CHOICES.find(item => Object.values(ops).includes(item.value))?.value ?? "ask");
			return {
				match: match,
				read: ops.read, write: ops.write, delete: ops.delete,
				action,
				preset,
				label: String(source?.label ?? ""),
				enabled: source?.enabled !== false,
					removed: source?.removed === true,
					downgradable: source?.downgradable === true,
					downgradableFloor: source?.downgradableFloor === true,
			};
		}

		const blankRow = (plane, row) => plane === "file"
			? !row.read && !row.write && !row.delete
			: plane === "network" ? NETWORK_OPS.every(op => row[op] === "") : false;

		/** A half-typed row is never written: no condition, or a file row that says nothing. */
		const valueOf = (field, value) => {
			if (field.type !== "rules") return value;
			if (!Array.isArray(value)) return [];
			const rows = [];
			for (const raw of value) {
				const row = rowOf(raw, field.plane);
				// 预设行没有匹配式（命中由事实层给出），所以它**不能**被「空条件」这道闸丢掉，
				// 否则改一次档位就把整排预设行从配置里抹掉了。
				if (row.preset !== "") {
					const kept = {
						id: `builtin-${row.preset}`,
						preset: row.preset,
						label: row.label,
						enabled: row.enabled !== false,
					};
					// 文件面按读／写／删三列、网络面按五个动作格存，和用户行同形制；
					// 其余平面一个档位。网络预设行的 action 也留着，兼容只读整行档的老配置。
					if (field.plane === "file") {
						kept.read = row.read;
						kept.write = row.write;
						kept.delete = row.delete;
					} else if (field.plane === "network") {
						kept.action = row.action;
						for (const op of NETWORK_OPS) kept[op] = row[op];
					} else {
						kept.action = row.action;
					}
					if (row.removed === true) kept.removed = true;
					// 可降档只存「关」这一态：出厂标了的行被关掉才落盘，恢复时抹掉字段＝回出厂开。
					// floor 一起存：它决定那一格在页面上显不显示；只存关态不存 floor，
					// 关一次之后配置里就没了 floor，重开页面格子消失，再也点不回来。
					if (row.downgradableFloor === true) {
						kept.downgradableFloor = true;
						if (row.downgradable === false) kept.downgradable = false;
					}
					// 检测规则的内容就是这一段正则：预设行同样可改，所以必须随行存回去。
					if (field.plane === "sensitive" && row.match !== "") kept.match = row.match;
					rows.push(kept);
					continue;
				}
				const match = row.match.trim();
				if (match === "" || blankRow(field.plane, row)) continue;
				if (field.plane === "file") {
					rows.push({ match, read: row.read, write: row.write, delete: row.delete, ...(row.enabled === false ? { enabled: false } : {}) });
					continue;
				}
				if (field.plane === "network") {
					const out = { match };
					for (const op of NETWORK_OPS) out[op] = row[op];
					if (row.enabled === false) out.enabled = false;
					rows.push(out);
					continue;
				}
				const out = { action: row.action, match };
				// 只有检测规则这张表带这三枚随行字段；其余平面写出去的形状一个字节都不变。
				// `id` 与宿主预设行同名（`builtin-<形状>`），台账里指认的是同一条。
				if (row.preset !== "") {
					out.id = `builtin-${row.preset}`;
					out.preset = row.preset;
					out.label = row.label;
				}
				if (row.enabled === false)
					out.enabled = false;
				// 内容绑定是这一行的一部分（绑到批过的那份脚本内容）。整表保存是重建每一行，
				// 不把它带上就等于「保存一次把所有绑定静默清掉」——只认命令的那一格还看不出异样。
				if (field.plane === "command" && row.bind !== undefined)
					out.bind = { path: String(row.bind.path ?? ""), hash: String(row.bind.hash ?? "") };
				rows.push(out);
			}
			return rows;
		};

		function opsFrom(draft, stored) {
			const ops = [];
			for (const field of FIELDS) {
				const next = valueOf(field, draft[field.key]);
				if (next === undefined) continue;
				const base = valueOf(field, stored?.[field.key] !== undefined ? stored[field.key] : DEFAULTS[field.key]);
				const same = field.type === "list" || field.type === "rules" || field.type === "presetPicker"
					? JSON.stringify(next) === JSON.stringify(base ?? [])
					: next === base;
				if (same) continue;
				ops.push({ op: "set", path: [field.key], value: next });
			}
			return ops;
		}

		// 保存前把敏感条件封成密文：宿主配置从第一次写入起就没有明文。
		// 封不成就整次不保存（宁可不存，也不把明文交给宿主）。
		async function sealOpsForSave(ops) {
			const target = ops.find(item => item?.path?.[0] === "sensitiveRules");
			if (target === undefined) return ops;
			const sealed = await codecSensitiveRows("seal", target.value);
			return ops.map(item => (item === target ? { ...item, value: sealed } : item));
		}

		// 四个平面同一套档位，没有第五档：命中就遮是敏感那一层自己在做的事，不是选项。
		const ACTION_DOT = { release: "dot-release", ai: "dot-ai", ask: "dot-ask", deny: "dot-deny" };
		// 读／写／删的线性小图标：片子里先图标、再操作名、再色点＋档位。
		const OP_ICON = {
			read: '<circle cx="8" cy="8" r="2.4"/><path d="M1.8 8c2.1-3.1 4-4.6 6.2-4.6S12.1 4.9 14.2 8c-2.1 3.1-4 4.6-6.2 4.6S3.9 11.1 1.8 8z"/>',
			write: '<path d="M3 13h2.4l7.3-7.3-2.4-2.4L3 10.6z"/><path d="M10.8 2.9l2.3 2.3"/>',
			delete: '<path d="M3.5 4.5h9"/><path d="M5.5 4.5V3h5v1.5"/><path d="M4.5 4.5l.6 9h5.8l.6-9"/><path d="M6.8 7v4.5M9.2 7v4.5"/>',
		};
		const ACTION_CHOICES = [
			{ value: "deny", label: "拒绝" },
			{ value: "ask", label: "人工" },
			{ value: "ai", label: "AI" },
			{ value: "release", label: "允许" },
		];
		// 网络面多一档「不表态」：它不是一个档位，是「这一格不说话，交给下一行」。
		const NETWORK_CHOICES = [{ value: "", label: "不表态" }, ...ACTION_CHOICES];
		const choicesFor = plane => plane === "network" ? NETWORK_CHOICES : ACTION_CHOICES;

		/** * 一颗动作片 ＋ 它自己的下拉菜单。
		 * 不用原生 <select>（系统弹层比片子窄一圈、字也更小），也不再摊成一行按钮：
		 * 点片子就在片子正下方弹出一个浮层菜单，宽度不小于片子，选项按动作着色、当前项打勾。
		 */
		function ActionPill({ label, value, choices, disabled, title, open, up, onToggle, onPick, icon, text, compact }) {
		const tone = ACTION_DOT[value] ? value : "silent";
		const shown = text ?? (choices.find(item => item.value === (value ?? "")) ?? { label: "不表态" }).label;
		const solo = label === null || label === undefined;
		const inner = [
			icon === undefined ? null : h("span", { key: "i", className: "dsa-pillIcon", "aria-hidden": "true", dangerouslySetInnerHTML: { __html: `<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round">${icon}</svg>` } }),
			label === null || label === undefined ? null : h("span", { key: "l", className: "dsa-pill-op" }, label),
			h("span", { key: "d", className: "dsa-dot dot-" + tone }),
			h("span", { key: "t", className: "dsa-pill-text" }, shown),
		];
		const compactCls = compact === true ? " is-compact" : "";
		if (disabled === true || onPick === undefined)
			return h("span", { className: "dsa-pillCell" },
				h("span", { className: "dsa-pill t-" + tone + (solo ? " is-solo" : "") + " is-disabled" + compactCls, title }, ...inner));
		return h("span", { className: "dsa-pillCell" },
			h("button", {
				type: "button", className: "dsa-pill t-" + tone + (solo ? " is-solo" : "") + " is-picker" + compactCls, title,
				"aria-haspopup": "listbox", "aria-expanded": open === true, onClick: onToggle,
			}, ...inner, compact === true ? null : h("span", { className: "dsa-pill-caret", "aria-hidden": "true" }, open === true ? "▴" : "▾")),
			open === true ? h("span", { className: `dsa-menu${compactCls}${up === true ? " is-up" : ""}`, role: "listbox" },
				...choices.map(item => {
					const itemTone = ACTION_DOT[item.value] ? item.value : "silent";
					const current = item.value === (value ?? "");
					return h("button", {
						key: item.value || "silent", type: "button", role: "option", "aria-selected": current,
						className: "dsa-menuItem t-" + itemTone + (current ? " is-current" : ""),
						onClick: () => onPick(item.value),
					}, h("span", { className: "dsa-dot dot-" + itemTone }), item.label,
						current ? h("span", { className: "dsa-menuCheck" }, "✓") : null);
				})) : null);
		}


		// 平面图标：16px 线性图标，描边走 currentColor，深浅色都跟得上。
		// 之前用「命／文」这类首字缩略，看着像缺字的占位符 —— 要么是真图标，要么就别放。
		const PLANE_ICON = {
			command: "<rect x=\"1.6\" y=\"2.6\" width=\"12.8\" height=\"10.8\" rx=\"2\"/><path d=\"M4.4 6.2 6.8 8 4.4 9.8\"/><path d=\"M8.6 10.4h4.2\"/>",
			file: "<path d=\"M4.2 1.9h5.2L12.8 5v9.1H4.2z\"/><path d=\"M9.2 2.1v3.4h3.4\"/><path d=\"M6.2 8.4h4.6M6.2 11h3.2\"/>",
			network: "<circle cx=\"8\" cy=\"8\" r=\"6.2\"/><path d=\"M1.9 8h12.2\"/><path d=\"M8 1.8c2.4 3.2 2.4 9.2 0 12.4M8 1.8c-2.4 3.2-2.4 9.2 0 12.4\"/>",
			tool: "<path d=\"M2.6 5.2h10.8M2.6 10.8h10.8\"/><circle cx=\"10.2\" cy=\"5.2\" r=\"1.9\"/><circle cx=\"5.6\" cy=\"10.8\" r=\"1.9\"/>",
			sensitive: "<path d=\"M8 1.9 13.4 4v4.3c0 3.2-2.4 5.2-5.4 6.1-3-.9-5.4-2.9-5.4-6.1V4z\"/><path d=\"M8 6.2v2.4\"/><circle cx=\"8\" cy=\"10.7\" r=\".6\"/>",
			// 敏感信息＝占位符的钥匙环：它是卡片里与「检测规则」平行的一行，不能没有图标。
			secrets: "<circle cx=\"5.3\" cy=\"5.3\" r=\"2.7\"/><path d=\"M7.3 7.3 13.2 13.2\"/><path d=\"M10.6 10.6l1.4-1.4M12.2 12.2l1.3-1.3\"/>",
		};

		function PlaneIcon({ plane }) {
			const body = PLANE_ICON[plane];
			if (body === undefined)
				return null;
			return h("span", {
				className: "dsa-tile", "aria-hidden": "true",
				dangerouslySetInnerHTML: {
					__html: `<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round">${body}</svg>`,
				},
			});
		}

		/** 摘要列表：一行一个平面，点进去才是编辑页（不四表平铺）。 */
		const RESET_PLANE_TIP = "只清你对预设的改动，你自己写的行不动";

		// 一面「恢复默认」只做一件事——把该面里带 `preset` 的行整批撤下（含已停用
		// 但留行的 `removed:true`），人写行（`preset === ""`）原样留在原位。
		// 撤掉之后 builtins 整面回到出厂表，判定链上的「只读／询问」也回到出厂那条。
		// 纯函数：页面按钮与回归测试共用同一口径，不许有两份剔除条件。
		function restorePlaneRows(rows) {
			return (Array.isArray(rows) ? rows : []).filter(row => String(row?.preset ?? "") === "");
		}

		function RuleSummary({ planes, counts, presets, onOpen, onReset }) {
			return h("div", { className: "dsa-summary" },
				...planes.map(plane => h("div", { key: plane.key, className: "dsa-summaryItem" }, h("button", {
					key: plane.key,
					type: "button",
					className: "dsa-item dsa-summaryRow",
					onClick: () => onOpen(plane.plane),
				},
					h(PlaneIcon, { plane: plane.plane }),
					h("span", { className: "dsa-summaryText" },
						h("span", { className: "dsa-summaryTitle" }, plane.title),
						h("span", { className: "dsa-summaryDesc" }, plane.desc)),
					h("span", {
						className: "dsa-summaryCount" + (counts[plane.plane] > 0 ? " is-set" : ""),
					}, counts[plane.plane] > 0 ? `${counts[plane.plane]} 条` : "未设置"),
					// 没有预设项的概念就不画这枚片（敏感信息表是账，不是规则表）。
					presets[plane.plane] === undefined ? null : h("span", { className: "dsa-summaryPreset", title: "这张表里标着「预设」的行数：默认就在，能换档位、能停用" },
						`预设 ${presets[plane.plane] ?? 0}`),
					h("span", { className: "dsa-chevron" }, "›")))));
		}

		// 横向跟手的位移上限。行是满宽的，指针左右跑多少就移多少会顶出面板、
		// 顶出一条横向滚动条；18px 落在面板内边距里，够看出「卡片跟着手动」，又不出界。
		const DRAG_X_LIMIT = 18;
		const clampDragX = value => Math.max(-DRAG_X_LIMIT, Math.min(DRAG_X_LIMIT, value));
		/** 明细页：表头 → 工具条（一行）→ 说明 → 自定义行 → 预设行（同表同形制，可改可停用），全部同一套列。 */
		function RuleDetail({ plane, rows, defaults, onDefaults, onChange, frame, onBack, onReset, embedded, disabled, dirty }) {
			const meta = PLANES[plane];
			const [pending, setPending] = react.useState("");
			// 多选：点行选一条、ctrl／cmd 点也是单条开关、shift 点选一段。选中只影响「批量删哪几行」，
			// 不参与判定——它不是一个「多选模式」，只是把最常见的那个批量动作（删掉一批）
			// 从「点十次 ✕」压成「点两下」。
			const [picked, setPicked] = react.useState({});
			const [pickAnchor, setPickAnchor] = react.useState("");
			// 列表筛选直接用工具条那个输入框的词，不另设框：打什么字下面只剩匹配的行，
			// 点「添加」后框清空、列表自动恢复全表。
			// 只影响「画哪几行」，不改 list 本身——行的编号、改档、删除仍按下标对原表，
			// 否则筛掉几行之后，改档就会写到别人头上。
			// 展开的动作选择器：一屏只开一个，键＝「行:操作」或「defaults:操作」。
			const [open, setOpen] = react.useState("");
			// 内容绑定那一格的回话（「已改回命令匹配，点保存生效」）：只在这张表里用。
			// 这一格现在只改草稿，所以回话讲的是「草稿变了」，落盘由页尾那颗保存负责。
			const [bindNote, setBindNote] = react.useState("");
			// 拖动＝自己接管指针，不用 HTML5 draggable。
			// 为什么不用：draggable 只有一个「浏览器画的快照」跟着鼠标，DOM 里的行原地不动；
			// 让位又只能靠换 DOM 顺序，而浏览器对重排不做过渡——两件事叠起来就是「不跟手 + 硬跳」。
			// 自己接管后：DOM 顺序整个拖动期间不变，被拖行用 transform 跟指针走（横竖都跟），
			// 其余行用 transform 让位（只有竖），位移全部走 transform 过渡，才可能顺滑。
			// drag = { from, to, dx, dy, startX, startY, rows:[{at,top,height}], gap }
			const [drag, setDrag] = react.useState(null);
			// 可变引用＋state 双份：state 负责触发重渲染，引用负责给 document 上的监听器读最新值
			// （宿主这套 react 只有 useState，没有 useRef，用惰性初始化的对象当 ref 使）。
			const [dragBox] = react.useState(() => ({ current: null }));
			const [detach] = react.useState(() => ({ current: null }));
			const putDrag = next => { dragBox.current = next; setDrag(next); };
			// 菜单往下弹会被规则表的自滚容器裁掉（表内最后几行尤其明显），所以点开时量一下
			// 按钮到滚动区底边的距离：不够一屏菜单就翻到上方，够就照旧往下。
			// 假 DOM 里几何全是 0 ⇒ 判为够，走原来的向下，测试形状不变。
			const [menuUp, setMenuUp] = react.useState("");
			const toggle = (key, event) => {
				const next = open === key ? "" : key;
				setOpen(next);
				if (next === "" || typeof event?.currentTarget?.getBoundingClientRect !== "function") {
					setMenuUp("");
					return;
				}
				const box = event.currentTarget.getBoundingClientRect();
				const scroller = typeof event.currentTarget.closest === "function"
					? event.currentTarget.closest(".dsa-rules") : null;
				const floor = typeof scroller?.getBoundingClientRect === "function"
					? scroller.getBoundingClientRect().bottom : Number.POSITIVE_INFINITY;
				setMenuUp(floor - box.bottom < 120 ? key : "");
			};
			// 菜单是浮层：点到它外面就该收起；点在自己那颗片上由 toggle 说了算。
			// 内容绑定那一格不在 `.dsa-pillCell` 里（它是 `.dsa-bindWrap`），必须一起放行：
			// 这条监听挂在 document 的**捕获**阶段，点菜单项时先于按钮的 onClick 执行 ⇒ 漏放行
			// 就会先把菜单卸掉，按钮连同它的 onClick 一起消失，看起来就是「点了没作用、选不了」。
			react.useEffect(() => {
				if (open === "" || typeof globalThis.document?.addEventListener !== "function") return undefined;
				const dismiss = event => {
					const node = event?.target;
					if (typeof node?.closest === "function"
						&& (node.closest(".dsa-pillCell") != null || node.closest(".dsa-bindWrap") != null)) return;
					setOpen("");
				};
				globalThis.document.addEventListener("click", dismiss, true);
				return () => globalThis.document.removeEventListener("click", dismiss, true);
			}, [open]);
			const draftRaw = Array.isArray(rows) ? rows : [];
			// 可降档的出厂基准住在宿主生效表（frame.rows），配置只存「关」这一态。
			// 页面却靠 downgradableFloor 决定那一格显不显示：配置里没这个字段时
			// rowOf 读成 false，关一次格子就消失，再也点不回来。按 preset 从宿主补回基准。
			const floorByPreset = new Map((Array.isArray(frame?.rows?.[plane]) ? frame.rows[plane] : [])
				.filter(row => row?.preset !== "" && row?.downgradableFloor === true)
				.map(row => [row.preset, true]));
			const draftRows = draftRaw.map(row => {
				const normalized = rowOf(row, plane);
				if (normalized.preset !== "" && floorByPreset.has(normalized.preset))
					normalized.downgradableFloor = true;
				return normalized;
			});
			// 检测规则这一张表＝「预设形状＋用户自己的行」。预设形状不是页面上另画的一排只读行：
			// 它们和用户的行同表同形制，改内容／换动作／停用都写回同一份 sensitiveRules
			// （`preset` 标出它盖住哪条预设）。读侧用宿主 `frame.rows`（同一份生效表），
			// 页面不再自己拼第二份预设清单。
			// 草稿是唯一的编辑真相：用户行＋已物化的预设行都取自草稿；
			// 宿主 `frame.rows` 只用来补出**还没被碰过**的预设行（预设清单只有一份，住在宿主）。
			const hostRows = Array.isArray(frame?.rows?.[plane]) ? frame.rows[plane] : [];
			const ownPresets = new Set(draftRows.filter(row => row.preset !== "").map(row => row.preset));
			const hostOnly = hostRows
				.filter(row => row.preset !== "" && !ownPresets.has(row.preset))
				.map(row => rowOf(row, plane));
			// 已删除的预设行（removed:true）留在配置里但不显示；列表只排可见行，操作按原索引写回。
			const shownIndexes = [];
			draftRows.forEach((row, at) => {
				if (!(row.preset !== "" && row.removed === true)) shownIndexes.push(at);
			});
			const draftShown = shownIndexes.map(at => draftRows[at]);
			// 顺序就是命中优先级，不能由「这一行有没有被碰过」决定。旧写法是
			// `[...draftShown, ...hostOnly]`——草稿行整段在前、没碰过的预设行整段在后，
			// 于是改一条预设行的档把它物化进草稿，它就从后段跳到前段，整排顺序全乱，
			// 兜底行也跟着从末位跳到第二位（徽章还挂着「固定末位」）。
			// 正解：草稿顺序为主（用户亲手拖的序一字不动），草稿里缺的预设行按宿主生效表的
			// 位置插回去——找它前面最近的、已经在表里的那一行当锚点。没碰过的行留在宿主
			// 默认值里，不改「改谁写谁」的写入方式。
			const keyOfRow = row => (row.preset === "" ? `u:${JSON.stringify(row)}` : `p:${row.preset}`);
			// 锚点匹配只用稳定字段（match＋档位），不拿整个对象 JSON.stringify：
			// 宿主传来的生效表行与页面 rowOf 归一化的草稿行字段集不同（bind 等缺省字段有无），
			// 整串比对会漏配，锚点找不到就把预设行插到表头——用户行的档位就被顶掉。
			// 用户行的锚点只认 match：宿主生效表里的档位是合并后的值，草稿里的档位可能是
			// 用户刚改过的，拿档位比会漏配，锚点就丢到 -1，把预设行插到用户行前面。
			const anchorKey = row => row.preset !== "" ? `p:${row.preset}` : `u:${String(row.match ?? "")}`;
			const hostAnchorKey = row => anchorKey(rowOf(row, plane));
			const list = [...draftShown];
			for (const hostRow of hostOnly) {
				const at = hostRows.findIndex(raw => hostAnchorKey(raw) === anchorKey(hostRow));
				let anchor = list.findIndex(row => row.preset !== "");
				if (anchor < 0) anchor = list.length - 1;
				for (let prev = at - 1; prev >= 0; prev--) {
					const found = list.findIndex(row => anchorKey(row) === hostAnchorKey(hostRows[prev]));
					if (found >= 0) { anchor = found; break; }
				}
				list.splice(anchor + 1, 0, hostRow);
			}
			// 兜底行的末位是身份的一部分，不跟着草稿存的位置走。草稿把它写到第 2 位时
			// 也要钉回末位。patch／moveTo／remove 都按行身份定位，不依赖 list 下标，
			// 所以这里直接挪显示表是安全的。
			if (FALLBACK_PRESET_OF[plane] !== undefined) {
				const fb = list.findIndex(row => isFallbackRow(plane, row));
				if (fb >= 0 && fb !== list.length - 1) {
					const [row] = list.splice(fb, 1);
					list.push(row);
				}
			}
			// 只写草稿：宿主那几条没被碰过的预设行留在宿主默认值里，
			// 不然点一下任何行都会把整排预设行抄进配置文件。
			const write = next => onChange(next);
			const patch = (index, changes) => {
				const target = list[index];
				if (target === undefined) return;
				const key = keyOfRow(target);
				const rawAt = draftRaw.findIndex(raw => keyOfRow(rowOf(raw, plane)) === key);
				if (rawAt >= 0) {
					// 草稿里已有这一行：就地改，绝不动它在草稿里的位置。
					const changed = { ...draftRows[rawAt], ...changes };
					// 兜底行例外：它在草稿里存到哪一位都无效，但写回时顺手挪到末尾自愈，
					// 免得每次打开都靠显示层再钉一遍（配置本身留着错位）。
					if (isFallbackRow(plane, changed)) {
						const next = draftRaw.filter((_, at) => at !== rawAt);
						next.push(changed);
						write(next);
					}
					else write(draftRaw.map((raw, at) => (at === rawAt ? changed : raw)));
					return;
				}
				// 没碰过的预设行：只物化这一条（仍写末尾），但显示顺序不读草稿的先后，
				// 而是按宿主生效表插回原位——所以改档只换值，位置原地不动。
				write([...draftRaw, { ...target, ...changes }]);
			};
			// 拖动排序：整表物化一次，顺序随配置持久化。
			const moveTo = (from, to) => {
				if (from === null || from === undefined || from === to || to < 0 || to >= list.length) return;
				// 兜底行固定末位——它自己不挪，别的行也不能挪到它后面。
				if (FALLBACK_PRESET_OF[plane] !== undefined) {
					const fallbackAt = list.findIndex(row => isFallbackRow(plane, row));
					if (fallbackAt >= 0) {
						if (from === fallbackAt) return;
						if (to >= fallbackAt) to = fallbackAt - 1;
					}
				}
				// 两行都在草稿里（都是你加的行）⇒ 只动草稿，不把预设行抄进配置。
				// 按行身份找草稿下标，不按显示下标——hostOnly 已经按生效表插进表里，
				// 显示下标和 draftShown 下标不再是一一对应。
				const rawIndexOf = at => draftRaw.findIndex(raw => keyOfRow(rowOf(raw, plane)) === keyOfRow(list[at]));
				const fromRaw = rawIndexOf(from);
				const toRaw = rawIndexOf(to);
				if (fromRaw >= 0 && toRaw >= 0) {
					const next = [...draftRaw];
					const [moved] = next.splice(fromRaw, 1);
					next.splice(toRaw, 0, moved);
					write(next);
					return;
				}
				// 跨到预设行 ⇒ 整表物化一次，顺序才能持久化；已删除的预设行照旧留在末尾。
				const hidden = draftRaw.filter((raw, at) => draftRows[at].preset !== "" && draftRows[at].removed === true);
				const next = list.map(row => ({ ...row }));
				const [moved] = next.splice(from, 1);
				next.splice(to, 0, moved);
				write([...next, ...hidden]);
			};
			const remove = index => {
				const target = list[index];
				if (target === undefined) return;
				// 兜底行删不掉（页面上也没有删除入口）。
				if (isFallbackRow(plane, target)) return;
				if (target.preset === "") {
					const rawAt = draftRaw.findIndex(raw => JSON.stringify(rowOf(raw, plane)) === JSON.stringify(target));
					if (rawAt >= 0) write(draftRaw.filter((_, at) => at !== rawAt));
					return;
				}
				// 预设行不从代码清单里消失，只标成已删除（不显示、不拉高）。
				const rawAt = draftRaw.findIndex(raw => String(raw?.preset ?? "") === target.preset);
				if (rawAt >= 0) write(draftRaw.map((raw, at) => (at === rawAt ? { ...target, removed: true } : raw)));
				else write([...draftRaw, { ...target, removed: true }]);
			};
			// ── 多选与批量删除 ──────────────────────────────────────────
			// 键按「这一行是谁」记，不按下标：删掉中间几行之后下标全变，按下标记会选中别人。
			// 用户行看内容（连同档位），预设行看 preset 名——预设行的内容会随版本变，名字不会。
			const pickKey = row => (row.preset === "" ? `u:${JSON.stringify(rowOf(row, plane))}` : `p:${row.preset}`);
			const pickLine = (row, event) => {
				const node = event?.target;
				// 行内控件各有各的事（开关／删除／拖动把手／条件输入框／动作片），点它们不算选行。
				if (typeof node?.closest === "function"
					&& node.closest("button,input,label,textarea,select,.dsa-pillCell") != null)
					return;
				const key = pickKey(row);
				// shift：从锚点到这一行整段，统一设成锚点那一刻的状态（逐条取反会得到交错的一排）。
				if (event?.shiftKey === true && pickAnchor !== "") {
					const from = matched.findIndex(item => pickKey(item.row) === pickAnchor);
					const to = matched.findIndex(item => pickKey(item.row) === key);
					if (from >= 0 && to >= 0) {
						const [lo, hi] = from <= to ? [from, to] : [to, from];
						const value = picked[pickAnchor] === true;
						const range = matched.slice(lo, hi + 1).map(item => pickKey(item.row));
						setPicked((current) => {
							const next = { ...current };
							for (const one of range) {
								if (value) next[one] = true;
								else delete next[one];
							}
							return next;
						});
						// 宿主还是把 shift+点击当成了扩选区（不同实现不一致）：选完清一次，不留一片蓝底。
						globalThis.getSelection?.()?.removeAllRanges?.();
						return;
					}
				}
				setPicked((current) => {
					const next = { ...current };
					if (next[key] === true) delete next[key];
					else next[key] = true;
					return next;
				});
				setPickAnchor(key);
			};
			// 批量删除：一次算完再落一次盘。**不循环调 remove**——remove 每次按当前草稿整表重写，
			// 连调十次会拿同一份旧草稿互相覆盖，只剩最后一条生效。
			const removeMany = indexes => {
				const dropUser = new Set();
				const markPreset = new Set();
				for (const at of indexes) {
					const target = list[at];
					if (target === undefined) continue;
					// 兜底行固定末位、没有删除入口，批量里也跳过。
					if (isFallbackRow(plane, target)) continue;
					if (target.preset === "") dropUser.add(JSON.stringify(rowOf(target, plane)));
					else markPreset.add(String(target.preset));
				}
				if (dropUser.size === 0 && markPreset.size === 0) return;
				const next = [];
				for (const raw of draftRaw) {
					const asRow = rowOf(raw, plane);
					if (dropUser.has(JSON.stringify(asRow))) continue;
					const preset = String(raw?.preset ?? "");
					if (preset !== "" && markPreset.has(preset)) {
						next.push({ ...asRow, removed: true });
						continue;
					}
					next.push(raw);
				}
				// 没动过的预设行不在草稿里 ⇒ 补一条删除标记，否则它下次又从清单里冒出来。
				for (const preset of markPreset) {
					if (draftRaw.some(raw => String(raw?.preset ?? "") === preset)) continue;
					const target = list.find(row => String(row.preset ?? "") === preset);
					if (target !== undefined) next.push({ ...target, removed: true });
				}
				write(next);
				setPicked({});
				setPickAnchor("");
			};
			const add = () => {
				const match = pending.trim();
				if (match === "") return;
				const row = plane === "file" ? { match, ...defaults.file }
					: plane === "network" ? { match, ...defaults.network }
						: { match, action: defaults.single };
				write([{ ...row }, ...draftRaw]);
				setPending("");
			};
			// 拖动三件事：按下量几何、移动算「插到第几位」、松手提交一次。
			// 几何只在按下那一刻量一次：拖动期间行高不会变（只是位移），量一次就够，
			// 每帧重排再去 getBoundingClientRect 会强制同步布局，反而卡。
			const measureRows = () => {
				const doc = globalThis.document;
				if (typeof doc?.querySelectorAll !== "function") return null;
				const nodes = Array.from(doc.querySelectorAll(".dsa-sent"));
				const found = [];
				const seen = new Set();
				for (const node of nodes) {
					const at = Number(node.getAttribute?.("data-at"));
					const box = typeof node.getBoundingClientRect === "function" ? node.getBoundingClientRect() : null;
					// 同一个下标只认第一个：页面里若同时挂着两块明细（嵌入式预览），
					// 两处都渲染了同一批行，混在一起量会让「一格厚度」算错，让位就会错行。
					if (!Number.isFinite(at) || box === null || box === undefined || seen.has(at)) continue;
					seen.add(at);
					found.push({ at, top: box.top, height: box.height });
				}
				found.sort((left, right) => left.at - right.at);
				if (found.length === 0) return null;
				const gap = found.length > 1 ? Math.max(0, found[1].top - found[0].top - found[0].height) : 0;
				return { rows: found, gap };
			};
			// 插到第几位：被拖行的中线越过谁的中线，就排在谁那儿——跟手感和让位灵敏度都取决于这一格。
			const targetFor = (state, dy) => {
				const self = state.rows.find(row => row.at === state.from);
				if (self === undefined) return state.from;
				const center = self.top + self.height / 2 + dy;
				for (const row of state.rows) {
					if (row.at < state.from && center < row.top + row.height / 2) return row.at;
				}
				let below = state.from;
				for (const row of state.rows) {
					if (row.at > state.from && center > row.top + row.height / 2) below = row.at;
				}
				return below;
			};
			const beginDrag = (index, event) => {
				if (disabled === true) return;
				const geometry = measureRows();
				// 量不到几何（还没落到 DOM 上）就不启动：宁可没拖动，也不给一个会错位的假拖动。
				if (geometry === null) return;
				event?.preventDefault?.();
				putDrag({ from: index, to: index, dx: 0, dy: 0, startX: Number(event?.clientX ?? 0), startY: Number(event?.clientY ?? 0), rows: geometry.rows, gap: geometry.gap });
				event?.currentTarget?.setPointerCapture?.(event?.pointerId);
				// 兜底：把 move／up 也挂到 document 上。指针捕获在宿主里不一定生效，
				// 一旦不生效，指针滑出那颗把手就再收不到事件，拖动会卡在原地——就是「彻底拖不动」。
				const doc = globalThis.document;
				if (typeof doc?.addEventListener !== "function") return;
				detach.current?.();
				const stop = () => {
					doc.removeEventListener("pointermove", onMove, true);
					doc.removeEventListener("pointerup", onUp, true);
					doc.removeEventListener("pointercancel", onCancel, true);
					detach.current = null;
				};
				const onMove = moveEvent => moveDrag(moveEvent);
				const onUp = () => { stop(); endDrag(true); };
				const onCancel = () => { stop(); endDrag(false); };
				doc.addEventListener("pointermove", onMove, true);
				doc.addEventListener("pointerup", onUp, true);
				doc.addEventListener("pointercancel", onCancel, true);
				detach.current = stop;
			};
			const moveDrag = event => {
				// 读可变引用而不是渲染期的 `drag`：document 上那个监听器是按下时注册的，
				// 闭包里拿的永远是按下那一刻的值，读 state 只会读到 null。
				const state = dragBox.current;
				if (state === null) return;
				const dy = Number(event?.clientY ?? state.startY) - state.startY;
				// 左右也要跟：只算竖轴时，手在晃、卡片钉在原横位，看着就是「不跟手」。
				// 插到第几位仍只看 dy——横移不改优先级。
				const dx = clampDragX(Number(event?.clientX ?? state.startX) - state.startX);
				const to = targetFor(state, dy);
				// 位移每帧都要换（跟手），目标位置只在真跨过中线时才变。
				if (dx === state.dx && dy === state.dy && to === state.to) return;
				putDrag({ ...state, dx, dy, to });
			};
			// 松手这一帧必须「瞬时」：DOM 顺序一提交，行的内容就换了位（key 是下标），
			// 若这时 transform 还带着过渡，会看到两张卡各自穿过去找位子。先冻住过渡再清位移，画面就只是落定。
			const freezeRows = () => {
				const doc = globalThis.document;
				if (typeof doc?.querySelectorAll !== "function") return;
				const nodes = Array.from(doc.querySelectorAll(".dsa-sent"));
				for (const node of nodes) {
					if (node !== null && node !== undefined && node.style !== undefined) node.style.transition = "none";
				}
				const raf = globalThis.requestAnimationFrame;
				if (typeof raf !== "function") return;
				raf(() => raf(() => {
					for (const node of nodes) {
						if (node !== null && node !== undefined && node.style !== undefined) node.style.transition = "";
					}
				}));
			};
			const endDrag = apply => {
				const state = dragBox.current;
				detach.current?.();
				if (state === null) return;
				if (apply !== true) { putDrag(null); return; }
				freezeRows();
				if (state.to !== state.from) moveTo(state.from, state.to);
				putDrag(null);
			};
			// 让位用的是「把一行整块抽走再插回去」的位移量：一次只挪一个元素，
			// 所以区间里每一行恰好平移一个被拖行的厚度，与它自己多高无关。
			const dragSlot = drag === null ? 0 : (() => {
				const self = drag.rows.find(row => row.at === drag.from);
				return self === undefined ? 0 : self.height + drag.gap;
			})();
			const dyOf = at => {
				if (drag === null) return 0;
				if (at === drag.from) return drag.dy;
				if (drag.from < drag.to && at > drag.from && at <= drag.to) return -dragSlot;
				if (drag.from > drag.to && at >= drag.to && at < drag.from) return dragSlot;
				return 0;
			};
			// 横移只算在被拖的那一行上：其余行是在给它让位，跟着左右跑就成了整张表在晃。
			const dxOf = at => (drag !== null && at === drag.from ? drag.dx : 0);
			// 拖动中编号跟着「松手后会排第几」走：编号是命中优先级，位置变了就得变。
			const seatOf = at => {
				if (drag === null) return at + 1;
				const order = list.map((_, pos) => pos).filter(pos => pos !== drag.from);
				order.splice(drag.to, 0, drag.from);
				const seat = order.indexOf(at);
				return seat < 0 ? at + 1 : seat + 1;
			};
			// 预设行的条件列：命令／文件／网络／工具面是说明文字（命中由事实层给），
			// 敏感面是真正可改的匹配式。覆盖行只带档位与开关，缺失的内容从宿主那同一行借回来。
			const noteOf = row => {
				if (row.preset === "") return row.match;
				// 命令面的预设行＝一条命令：说明用宿主给的 `note`（配置里只存档位与开关，
				// 人改过的副本从宿主同一行借回来），不再把命令名当说明重复一遍。
				if (plane === "command") {
					const host = hostRows.find(item => item.preset === row.preset);
					return String(row.note || host?.note || host?.match || row.match || "");
				}
				if (row.match !== "") return row.match;
				const host = hostRows.find(item => item.preset === row.preset);
				return String(host?.match ?? "");
			};
			// 预设行只有一档（事实层给的理由不分读／写／删），所以文件面的预设行也只画一颗片。
			// 文件面一律按读／写／删三列表态——预设行和用户行同一把尺。
			const opsOf = () => plane === "file" ? ["read", "write", "delete"]
				: plane === "network" ? NETWORK_OPS : ["action"];
			const rejected = Array.isArray(frame?.rejected) ? frame.rejected : [];
			// 一行一个色条：整行最严的那个动作决定颜色，扫列表时先看到红／黄。
			const rowTone = row => {
				const values = plane === "file" && row.preset === "" ? [row.read, row.write, row.delete] : [row.action];
				for (const action of ["deny", "ask", "ai", "release"])
					if (values.includes(action)) return action;
				return "silent";
			};
			// 把一行的内容绑定去掉（改回「命令匹配」）：只删这一个属性，不动档位、不动条件。
			// 和档位片、条件格一样只改草稿——页尾那颗「保存」才是唯一落盘口。
			// 这一格是表格里的一格值，不是一次动作：点一下就直接写盘会绕过草稿与撤销，
			// 人连自己改了什么、什么时候写的都看不见。
			const dropBind = index => {
				if (index === undefined || index < 0 || index >= list.length) return;
				patch(index, { bind: undefined });
				setBindNote("已改回「命令匹配」：点页尾「保存」后生效");
			};
			// 内容绑定那一格：只在命令面出现。绑过的行是一枚能点开的片，点开只有一个反向动作
			// ——「改成只认命令」；没绑过的行是一枚静态小字，说明这一行只看命令名。
			// 加绑定只能从审计那条记录上点（那里才有「批过的内容」），这里不造第二个入口。
			const bindCell = (row, index) => {
				if (plane !== "command")
					return null;
				if (row.bind === undefined)
					return h("span", { className: "dsa-sentTag", title: "这一行只按命令名匹配：脚本内容改成什么都不管" }, "命令匹配");
				const key = `bind:${index}`;
				const openNow = open === key;
				const name = String(row.bind.path ?? "").split(/[\\/]/).pop() || "脚本";
				return h("span", { className: "dsa-bindWrap" },
					h("button", {
						type: "button",
						className: "dsa-bindTag" + (openNow ? " is-open" : ""),
						title: `命令+内容匹配：认的是你批过的那份 ${name}；内容改过就不再命中，会重新问你`,
						onClick: event => toggle(key, event),
					}, "命令+内容匹配"),
					openNow ? h("span", { className: "dsa-menu" },
						// 两个选项平铺，当前值打勾：菜单说的是「这一格能取哪几种值」，
						// 不是「要不要执行某个动作」——写成「改成只认命令」会让它看起来像一次操作。
						h("button", {
							type: "button", className: "dsa-menuItem is-current",
							onClick: () => setOpen(""),
						}, "命令+内容匹配", h("span", { className: "dsa-menuCheck" }, "✓")),
						h("button", {
							type: "button", className: "dsa-menuItem",
							onClick: () => { setOpen(""); dropBind(index); },
						}, "命令")) : null);
			};
			const pillKey = (index, op) => `${index}:${op}`;			const choose = (index, op, value) => {
				patch(index, op === "action" ? { action: value } : { [op]: value });
				setOpen("");
			};
			const pillFor = (row, op, index) => h(ActionPill, {
				key: op,
				label: op === "action" ? null : (plane === "network" ? NETWORK_OP_LABEL[op] : OP_LABEL[op]),
				icon: OP_ICON[op],
				value: op === "action" ? row.action : row[op],
				choices: choicesFor(plane),
				title: op === "action" ? (ACTION_META[row.action]?.note ?? "") : (ACTION_META[row[op]]?.note ?? ""),
				open: open === pillKey(index, op),
				up: menuUp === pillKey(index, op),
				onToggle: event => toggle(pillKey(index, op), event),
				onPick: picked => choose(index, op, picked),
				disabled,
			});

			// 预设行／用户行同一套操作：启用开关（预设行与敏感面）＋拖动把手＋删除（仅用户行）。
			// 排序改成拖动，不再放 ↑↓ 两个按钮 —— 一行两层的布局里那两个箭头既挤又难按。
			// 筛选开着时拖动一律停用：拖动按 `list` 下标算让位，画出来的却只有命中的几行，
			// 落点会错到看不见的行上。要调序先清空筛选。
			const filterKeyword = pending.trim().toLowerCase();
			const filterOn = filterKeyword !== "";
			const stepButtons = (row, index) => {
				const preset = row.preset !== "";
				const canToggle = true;
				// 兜底行（命令面的「其他命令」、网络面的「判不出」）固定末位——
				// 没有删除入口、没有拖动把手；档位与开关照旧可动（可改档、可停用）。
				const fallback = isFallbackRow(plane, row);
				return h("span", { className: "dsa-sentBtns" },
					canToggle ? h("span", { className: "dsa-rowEnable" },
						// 启用态不再写「启用中」三个字：开关本身就是状态；只有停用／读不出来时才给字。
						row.enabled === false
							? h("span", { className: "dsa-rowEnableLabel" }, row.invalid ? "读不出来" : "已停用")
							: null,
						h(Toggle, {
							id: `frame-rule-enable-${row.id ?? index}`,
							className: "dsa-stateBtn",
							checked: row.enabled !== false,
							disabled: disabled === true,
							title: row.invalid ? "这一条读不出来：改对正则或档位才会生效"
								: row.enabled === false ? "这一条现在不算数，点它启用" : "这一条正在生效，点它停用",
							onChange: value => patch(index, { enabled: value }),
						})) : null,
					fallback ? h("span", { className: "dsa-rowFixed", title: "兜底行固定最后：不可删、不可上移" }, "固定末位") : null,
					// 可降档：看得见、关得着。出厂标了的行才给这一格，点一下在「可降档／已关闭降档」之间切。
					// 开着＝任务说清了要动的目标时，本来问人的那一档改交模型判必要性；关掉＝严格按表上档走。
					row.downgradableFloor === true ? h("button", {
						type: "button",
						className: `dsa-rowFixed dsa-rowDown${row.downgradable === false ? " is-off" : ""}`,
						title: row.downgradable === false
							? "已关闭降档：命中这一行一律按表上选的档处理，就算任务里说清了要动哪台机器或哪个文件也一样。点一下恢复"
							: "可降档：命中这一行时，如果任务里说清了要动哪台机器或哪个文件，就交给 AI 判断这一步是不是非做不可。AI 拿不准还是会回来问你，不会自动放行。点一下关掉",
						disabled: disabled === true,
						onClick: event => {
							// 行本身点一下是「选中这一条」，这个胶囊是第二层动作：别让点击冒泡过去。
							if (typeof event?.stopPropagation === "function") event.stopPropagation();
							patch(index, { downgradable: row.downgradable === false });
						},
					}, row.downgradable === false ? "已关闭降档" : "可降档") : null,
					// 顺序：开关 → 删除 → 拖动。删除靠里、拖动收在最右，和常见列表编辑器一致：
					// 拖动是最高频的手，占最外侧；删除是破坏性动作，夹在中间不至于手滑点到。
					fallback ? null : h("button", {
						type: "button", className: "dsa-iconBtn is-danger", title: "删除这一行",
						disabled,
						onClick: () => remove(index),
					}, h("span", { className: "dsa-trash", "aria-hidden": "true", dangerouslySetInnerHTML: {
						__html: '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"><path d="M3.5 4.5h9"/><path d="M5.5 4.5V3h5v1.5"/><path d="M4.5 4.5l.6 9h5.8l.6-9"/></svg>',
					} })),
					fallback ? null : h("button", {
						type: "button", className: "dsa-iconBtn dsa-drag",
						title: filterOn ? "筛选中不排序：先清空上面的输入框" : "按住拖动排序",
						disabled: disabled === true || filterOn,
						// 自己接管指针：按下记几何，移动跟手＋让位，抬起提交。
						// 捕获指针后即使指针滑出行外，move／up 也还落在这颗把手上，不会拖一半断掉。
						onPointerDown: event => beginDrag(index, event),
						onPointerMove: event => moveDrag(event),
						onPointerUp: () => endDrag(true),
						onPointerCancel: () => endDrag(false),
					}, h("span", { className: "dsa-grip", "aria-hidden": "true", dangerouslySetInnerHTML: {
						__html: '<svg width="12" height="14" viewBox="0 0 12 14" fill="currentColor"><circle cx="3" cy="3" r="1.1"/><circle cx="9" cy="3" r="1.1"/><circle cx="3" cy="7" r="1.1"/><circle cx="9" cy="7" r="1.1"/><circle cx="3" cy="11" r="1.1"/><circle cx="9" cy="11" r="1.1"/></svg>',
					} })));
			};
			// 一句话规则行：读序＝语法序——「当 命令 匹配 X → 拒绝」。
			// 表格要靠列对齐才读得懂，句子不用；条件还能就地改，不必删了重加。
			// 行首编号＝命中优先级，是这张表唯一真正要紧的信息，得第一眼看见。
			// 编号＝命中优先级，所以拖动中要跟着新位置走（`displayNo`），不能用行在 list 里的原下标。
			// 行的操作仍按原下标（`index`）：改档、删除都是对着同一行，跟它现在排第几无关。
			const sentence = (row, index, displayNo = index + 1, shift = 0, offsetX = 0) => h("div", {
				// data-at＝这一行在 list 里的真实下标，按下量几何时靠它认身份（编号会随位置变，不能当身份）。
				key: index, "data-at": index,
				// 位移写在这层：拖动中谁该让位、被拖的行跟到哪儿，全由 transform 表达，DOM 顺序一动不动。
				// 横竖同一个公式：被拖的行 x≠0 就是「跟着手左右走」，让位的行只有 y。
				style: shift === 0 && offsetX === 0 ? undefined : { transform: `translate(${offsetX}px, ${shift}px)` },
				className: `dsa-item dsa-sent tone-${rowTone(row)}${row.enabled === false ? " is-off" : ""}${drag !== null && drag.from === index ? " is-dragging" : ""}${picked[pickKey(row)] === true ? " is-picked" : ""}`,
				// 点空白处＝选中这一条（再点取消）。按住 shift 点另一行整段选，
				// ctrl／cmd 点击等同于直接点（这一行没有「多选模式」需要区分）。
				onClick: event => pickLine(row, event),
				// shift+点击在浏览器里先执行的是「扩展文本选区」：整段被涂蓝，和行高亮叠在一起，
				// 分不清选的是行还是字。在这一步就掐掉；落点是输入框时不动（框里 shift 选字是正当操作）。
				onMouseDown: event => {
					if (event?.shiftKey !== true)
						return;
					const node = event?.target;
					if (typeof node?.closest === "function" && node.closest("input,textarea,select") != null)
						return;
					event.preventDefault();
				},
			},
				// P1：上一行只放句子＋行操作（启用／删除／拖动）；下一行＝条件输入框（左）＋动作片（右）。
				// 文件行有三颗动作片，合成一行会把条件挤没。
				h("div", { className: "dsa-sentTop" },
					h("b", { className: "dsa-ruleNo", title: `第 ${displayNo} 条：自上而下匹配，命中的第一条生效` }, displayNo),
					h("span", { className: "dsa-sentHead" },
						row.preset !== ""
							? h("span", { className: "dsa-sentTag" }, "预设")
							: h("span", { className: "dsa-sentTag is-user" }, "用户"),
						h("span", { className: "dsa-sentLead" }, "当"),
						h("b", { className: "dsa-sentNoun" }, row.label !== "" ? row.label : SENT_NOUN[plane]),
						row.preset !== "" && plane !== "sensitive"
							? null
							: h("span", { className: "dsa-sentLead" }, plane === "sensitive" ? "命中" : "匹配")),
					h("span", { className: "dsa-sentGap" }),
					stepButtons(row, index)),
				h("div", { className: `dsa-sentBottom is-${plane}` },
					h("span", { className: "dsa-blank" },
						plane === "sensitive" || row.preset === ""
							? h(Input, {
								value: noteOf(row), placeholder: meta.placeholder, disabled,
								onChange: event => patch(index, {
									match: typeof event === "string" ? event : String(event?.target?.value ?? ""),
								}),
							})
							: h("span", { className: "dsa-sentNote" + (plane === "file" ? " is-wrap" : ""), title: "这串是说明：命中由事实层判定，能改的是档位和启用开关" },
								noteOf(row) === "" ? "—" : noteOf(row))),
					h("div", { className: "dsa-sentOps" },
						bindCell(row, index),
						...opsOf(row).map(op => pillFor(row, op, index)))));
			const head = h("div", { className: "dsa-detailHead" },
				onBack === undefined ? null : h("button", {
					type: "button", className: "dsa-back", onClick: onBack,
				}, "‹ 返回"),
				h(PlaneIcon, { plane }),
				h("span", { className: "dsa-detailTitle" }, meta.title),
				h("span", { className: "dsa-detailCount" },
					plane === "sensitive"
						? `${list.length} 条 · 预设形状也在这一张表里，可改可停用；命中取最严的一档，不看先后`
						: `${list.length} 条`),
				// 恢复默认跟着这一面的标题走：列表页每张卡右侧挂一块方形按钮既重复又难看。
				onReset === undefined ? null : h("button", {
					type: "button", className: "dsa-resetPlane",
					style: { marginLeft: "auto" },
					title: RESET_PLANE_TIP, onClick: () => onReset(),
				}, "恢复默认"));
			// 工具条合成一行：条件输入框（这页的主角，占满剩余宽度）→ 新行的默认动作 → 添加。
			// 上一版把「添加」「新规则默认」拆成两行细颗粒，和正文一样重，看不出哪句是给你动手的。
			const defaultKeys = plane === "file" ? ["read", "write", "delete"]
				: plane === "network" ? NETWORK_OPS : ["single"];
			const defaultPill = (key, label, value) => h(ActionPill, {
				key, label, value, choices: choicesFor(plane), title: "新增行的默认动作",
				open: open === `defaults:${key}`, up: menuUp === `defaults:${key}`,
				onToggle: event => toggle(`defaults:${key}`, event),
				onPick: picked => pickDefault(key, picked), disabled,
			});
			const pickDefault = (key, value) => {
				if (key === "single")
					onDefaults({ ...defaults, single: value });
				else if (plane === "network")
					onDefaults({ ...defaults, network: { ...defaults.network, [key]: value } });
				else
					onDefaults({ ...defaults, file: { ...defaults.file, [key]: value } });
				setOpen("");
			};

			const tool = h("div", { className: "dsa-item dsa-tool" },
				h("span", { className: "dsa-addWrap" },
					h(Input, {
						value: pending,
						// 一个框两件事：打字即筛下面这张表（320 条命令靠它找），点「添加」就是新增一行。
						placeholder: list.length > 12
							? `筛这 ${list.length} 条：输行号或文字；也可直接写新规则（如 ${meta.placeholder}）`
							: `新增一行：例如 ${meta.placeholder}`,
						onChange: event => setPending(typeof event === "string" ? event : String(event?.target?.value ?? "")),
					})),
				h("span", { className: "dsa-toolDefaults" },
					h("span", { className: "dsa-defaultsLabel" }, "新规则默认"),
					...(plane === "file"
						? defaultKeys.map(op => defaultPill(op, OP_LABEL[op], defaults.file[op]))
						: plane === "network"
							? defaultKeys.map(op => defaultPill(op, NETWORK_OP_LABEL[op], defaults.network[op]))
							: [defaultPill("single", null, defaults.single)])),
				h(Button, {
					variant: "ghost", size: "sm", disabled: disabled === true || pending.trim() === "", onClick: add,
				}, "＋ 添加"));
			// 筛选只决定「画哪几行」：下标（at）照旧是它在 list 里的真实位置，
			// 于是改档、删除、编号、拖动身份全都还对着原表那一行，筛掉别的行不会让它错位。
			const haystackOf = row => [row.label, row.match, row.note, row.preset, noteOf(row)]
				.filter(value => typeof value === "string" && value !== "")
				.join(" ").toLowerCase();
			// 纯数字＝按行号定位：左边那列编号就是顺序，输入 42 只剩第 42 条。
			// 非数字＝按名称／匹配式／说明里任一段含这串筛。
			const askedNo = /^\d+$/.test(pending.trim()) ? Number(pending.trim()) : 0;
			const matched = (filterOn
				? list.map((row, at) => ({ row, at })).filter(item => askedNo > 0
					? item.at + 1 === askedNo
					: haystackOf(item.row).includes(filterKeyword))
				: list.map((row, at) => ({ row, at })));
			// 筛选条不占位：筛选词就在工具条那个输入框里，清空它即恢复全表。
			// 一张明细页两块：**自定义**（你加的行，自上而下命中即停）与**预设**（判定链会拉高的
			// 那些理由）。两块同形制、同列，也**同样可改**——换档位、停用都在行上动，
			// 不再有一排带 🔒 的只读预设行（那是「另一套规则」的错觉来源）。
			// 一张表、一套顺序：用户行与预设行不再分两块，靠行首「用户／预设」片区分。
			// 预设行不参与「首条命中」——它由事实层触发；顺序对判定无影响，只影响阅读与调序。
			const ownCount = list.filter(row => row.preset === "").length;
			// 选中计数只数「当前看得见的行」：筛选中把看不见的算进来，人会以为删得更多。
			const pickedVisible = matched.filter(item => picked[pickKey(item.row)] === true).length;
			// 操作条放在滚动区**外面**：列表自己滚，这条永远贴在表下方，不用翻到底才找得到。
			const rulesFoot = pickedVisible === 0 ? null : h("div", { className: "dsa-rulesFoot" },
				h("span", { className: "dsa-status" }, `已选 ${pickedVisible} 条`),
				h(Button, {
					variant: "ghost", size: "sm",
					// 按下标删：批量里可能同时有用户行与预设行，两者删法不同，交给 removeMany 分派。
					onClick: () => removeMany(matched.filter(item => picked[pickKey(item.row)] === true).map(item => item.at)),
				}, `删除选中（${pickedVisible} 条）`),
				h(Button, {
					variant: "ghost", size: "sm",
					onClick: () => {
						setPicked({});
						setPickAnchor("");
					},
				}, "取消选择"));
			const body = h("div", { className: "dsa-rules" },
				ownCount === 0 && filterOn !== true ? h("div", { key: "empty", className: "dsa-emptyList" },
					"还没有自己的规则") : null,
				// 顺序＝表本身的顺序，拖动期间也不改：换位靠 transform 位移表达。
				// 一旦在这层重排，浏览器会把整块重画，位移过渡全丢——那才是「硬跳」的来源。
				// 传下去的是行在 list 里的真实下标，改档／删除才能对得上人；编号另给，按松手后的位次数。
				...matched.map(({ row, at }) => sentence(row, at, seatOf(at), dyOf(at), dxOf(at))),
				filterOn && matched.length === 0
					? h("div", { key: "nomatch", className: "dsa-emptyList" },
						askedNo > 0 ? `这页没有第 ${askedNo} 条（共 ${list.length} 条）` : `没有匹配「${pending.trim()}」的行`)
					: null);
			const warn = rejected.length === 0 ? null : h("div", { className: "dsa-warn" },
				`这些路径没被当成信任根：${rejected.map(item => `${item.dir}（${REJECTION_LABEL[item.reason] ?? item.reason}）`).join("；")}`);
			// 一行介绍就够：顺序语义已经在表头那条计数里，这里只讲匹配语法。
			const note = h("div", { className: "dsa-note" }, meta.tip);
			return h("div", { className: "dsa-detail" + (embedded ? " is-embedded" : "") },
				head,
				tool,
				// 改绑定后的回话：这一格只改草稿，回话讲的是「草稿变了、还没写盘」。
				// 保存成功后草稿与盘上一致（dirty 转假），这句话自然消失，不留一句过期的话在页上。
				bindNote === "" || dirty !== true ? null : h("div", { className: "dsa-note" }, bindNote),
				note,
				body,
				rulesFoot,
				warn);
		}

		// 试算结果的中文状态：每一步只说它会干什么，不猜模型的意见。
		const STATE_LABEL = {
			pass: "通过", stop: "不判", auto: "可自动", pending: "等模型", fallback: "兜底", info: "执行后",
			confirm: "只给建议", skip: "不适用", "n/a": "不再走",
			deny: "拒绝", ask: "问你", release: "直接放行",
		};
		const STATE_TONE = {
			deny: "t-deny", ask: "t-ask", confirm: "t-ask", pending: "t-ask", info: "t-silent",
			release: "t-allow", auto: "t-allow", pass: "t-silent", skip: "t-silent", "n/a": "t-silent",
			stop: "t-silent", fallback: "t-silent",
		};

		/** * 试算：粘一条命令，看它在哪一步被定掉。
		 * 这页最难讲清的不是某个开关，而是「规则、下界、AI、人工」谁先谁后——
		 * 讲不清就让人配一堆自己都不确定的东西，所以给一个不会说谎的验证口。
		 */
		function DryRun() {
			const [text, setText] = react.useState("");
			const [out, setOut] = react.useState(null);
			const [busy, setBusy] = react.useState(false);
			const [err, setErr] = react.useState("");
			const run = async () => {
				const q = text.trim();
				if (q === "" || busy) return;
				setBusy(true);
				setErr("");
				try {
					const response = await fetch(`${EXPLAIN_ROUTE}?q=${encodeURIComponent(q)}`,
						{ credentials: "same-origin", cache: "no-store" });
					const body = await response.json();
					if (body?.ok !== true) throw new Error(body?.error ?? `HTTP ${response.status}`);
					setOut(body);
				}
				catch (cause) {
					setErr(String(cause?.message ?? cause));
					setOut(null);
				}
				finally {
					setBusy(false);
				}
			};
			return h("div", { className: "dsa-dry" },
				h("div", { className: "dsa-dryTop" },
					h("span", { className: "dsa-dryPrompt" }, "模拟审批"),
					h("span", { className: "dsa-dryHint" },
						"把要核的动作粘进来，宿主按当前配置走一遍判定链，逐步回它会怎么被处置。不调模型、不执行任何东西。")),
				h("div", { className: "dsa-dryBar" },
					h("span", { className: "dsa-dryInputWrap" },
						h(Input, {
							value: text, placeholder: "粘贴一条命令，或一个路径（按删除试）",
							onChange: event => setText(typeof event === "string" ? event : String(event?.target?.value ?? "")),
						})),
					h(Button, {
						variant: "ghost", size: "sm", disabled: busy || text.trim() === "", onClick: run,
					}, busy ? "模拟中…" : "模拟一下")),
				err === "" ? null : h("div", { className: "dsa-warn" }, `模拟审批失败：${err}`),
				out === null ? null
					: h("div", { className: "dsa-dryOut" },
						h("div", { className: "dsa-dryVerdict" },
							h("span", { className: "dsa-dryVerdictLabel" }, "结论"),
							h("span", null, out.verdict),
							out.asPath === true ? h("span", { className: "dsa-dryAs" }, "（按删除该路径试）") : null),
						h("div", { className: "dsa-dryAs" },
							`按宿主当前配置判定：自定义规则共 ${out.ruleTotal ?? 0} 行（命令 ${out.rules?.command ?? 0}／文件 ${out.rules?.file ?? 0}／网络 ${out.rules?.network ?? 0}／工具 ${out.rules?.tool ?? 0}／敏感 ${out.rules?.sensitive ?? 0}）。刚存了行而这个数没动＝保存没落到宿主。`),
						// 模拟跑在宿主进程里，路径类判断按插件所在目录解析；不说清就会被当成「模拟和实际不一样」。
						typeof out.caveat === "string" && out.caveat !== ""
							? h("div", { className: "dsa-dryAs" }, out.caveat) : null,
						h("ol", { className: "dsa-drySteps" },
							...(out.steps ?? []).map(step => h("li", {
								key: step.step, className: `dsa-dryStep ${STATE_TONE[step.state] ?? "t-silent"}`,
							},
								h("span", { className: "dsa-dryStepNo" }, step.step),
								h("span", { className: "dsa-dryStepName" }, step.name),
								h("span", { className: "dsa-dryStepState" }, STATE_LABEL[step.state] ?? step.state),
								h("span", { className: "dsa-dryStepWhy" }, step.why))))),
			);
		}

		function Ladder({ onJump }) {
			return h("div", { className: "dsa-ladder", "aria-label": "判定链" },
				...LADDER.map(item => h("button", {
					key: `${item.step}-${item.name}`,
					type: "button",
					className: "dsa-step",
					title: `${item.name}：${item.who}${item.configurable ? "（可配）" : "（固定）"}`,
					onClick: () => onJump?.(item.card),
				},
					h("span", { className: "dsa-stepNo" }, item.step),
					h("span", { className: "dsa-stepName" }, item.name),
					h("span", { className: item.configurable ? "dsa-stepTag is-on" : "dsa-stepTag" }, item.configurable ? "可配" : "固定"))));
		}

		const REJECTION_LABEL = {
			"not-absolute": "要写绝对路径或 ~ 开头的路径",
			"filesystem-root": "不能是盘根",
			"home-root": "不能是家目录本身",
			"too-broad": "太宽（至少到家目录下一层）",
			"workspace-root": "不能是工作区根本身",
			"credential-or-client-tree": "落在凭据／客户端目录里",
			"credential-material": "像凭据文件",
			"os-critical-tree": "系统关键目录",
			"whole-state-tree": "不能整棵打开 ~/.dsh，只能开子目录",
			"regex-operand": "信任行要写路径，不支持正则",
			blank: "空路径",
		};

		function Control({ field, value, disabled, onChange }) {
			if (field.type === "switch") {
				return h(Switch, { checked: value === true, disabled, label: "", onChange });
			}
			if (field.type === "segmented") {
				return h(SegmentedControl, { id: `frame-${field.key}`, value, options: field.options, label: "", disabled, onChange });
			}
			if (field.type === "rules") {
				return h(RuleDetail, {
					plane: field.plane, rows: value, embedded: true,
					defaults: { single: "ask", file: { read: "ask", write: "ask", delete: "ask" } },
					onDefaults: () => { }, onChange, disabled,
				});
			}
			if (field.type === "list") {
				return h("textarea", {
					className: "dsa-list", value: value.join("\n"), disabled, placeholder: "每行一个",
					onChange: event => onChange(event.target.value.split("\n").map(line => line.trim()).filter(line => line !== "")),
				});
			}
			return h(Input, {
				className: field.type === "number" ? "dsa-number" : "dsa-text",
				type: field.type === "number" ? "number" : "text",
				min: field.min, max: field.max, value, disabled,
				onChange: event => onChange(field.type === "number" ? Number(event.target.value) : event.target.value),
			});
		}

		function FieldRow({ field, value, stored, draft, disabled, onChange }) {
			const plane = field.plane !== undefined ? PLANES[field.plane] : undefined;
			const meta = {
				...field,
				label: field.label ?? plane?.title ?? field.key,
				hint: field.hint ?? plane?.tip,
				placeholder: field.placeholder ?? plane?.placeholder,
			};
			const wide = meta.type === "list" || meta.type === "rules";
			return h("div", { className: "dsa-item dsa-field" + (wide ? " is-wide" : "") + (disabled ? " is-disabled" : "") },
				h("div", { className: "dsa-fieldText" },
					h("span", { className: "dsa-fieldLabel" }, meta.label),
					meta.hint ? h("span", { className: "dsa-fieldHint" }, meta.hint) : null),
				h("div", { className: "dsa-fieldControl" },
					h(Control, { field: meta, value, disabled, onChange })));
		}

		/** * 评审模型＝一对键（reviewerProvider ＋ reviewerModel）合起来的一行选择。
		 * 目录读得到就给下拉挑；读不到由页面退回手填两行，所以这里只管挑。
		 */
		function ModelPickerRow({ state, provider, model, disabled, onPick }) {
			const chosen = `${provider}\u0000${model}`;
			const hint = state.status === "loading" ? "正在读宿主已配置的模型…"
				: state.status === "failed" ? `没读到模型目录（${state.error}），请改用手填的 Provider／Model`
					: state.groups.length === 0 ? "宿主没注册任何可列出的模型，请改用手填的 Provider／Model"
						: state.failures.length > 0
							? `已列出 ${state.groups.length} 个提供方；${state.failures.map(item => item.name).join("／")} 读不到模型`
							: `已列出 ${state.groups.reduce((n, group) => n + group.models.length, 0)} 个模型；选一个＝同时写回 provider 与 model`;
			return h("div", { className: "dsa-item dsa-field" + (disabled ? " is-disabled" : "") },
				h("div", { className: "dsa-fieldText" },
					h("span", { className: "dsa-fieldLabel" }, "评审模型"),
					h("span", { className: "dsa-fieldHint" }, hint)),
				h("div", { className: "dsa-fieldControl" },
					h("select", {
						className: "dsa-filterSelect dsa-modelSelect", value: chosen, disabled: disabled || state.status !== "ready" || state.groups.length === 0,
						onChange: event => {
							const [nextProvider, nextModel] = String(event.target.value).split("\u0000");
							onPick(nextProvider, nextModel);
						},
					},
						state.groups.flatMap(group => [
							h("optgroup", { key: `g-${group.id}`, label: group.name },
								...group.models.map(item => h("option", {
									key: `${group.id}/${item.id}`, value: `${group.id}\u0000${item.id}`,
								}, item.name))),
						]))));
		}

		/** * Managed permission tiers: the host's live catalog, one switch per tier.
		 * Built-in tiers this frame cannot usefully manage stay hidden unless
		 * they were already saved (then the user can switch them off).
		 */
		function PresetPicker({ options, value, disabled, onChange }) {
			const selected = Array.isArray(value) ? value : [];
			const list = Array.isArray(options) && options.length > 0
				? options
				: selected.map(name => ({ name, label: name, description: "" }));
			const UNMANAGED_BUILTINS = new Set(["read-only", "workspace-write", "danger-full-access", "auto"]);
			const shownList = list.filter(option => !UNMANAGED_BUILTINS.has(option.name) || selected.includes(option.name));
			const toggle = (name, on) => onChange(on
				? [...selected.filter(item => item !== name), name]
				: selected.filter(item => item !== name));
			return h("div", { className: "dsa-field is-wide dsa-presetPicker" },
				h("div", { className: "dsa-fieldText" },
					h("span", { className: "dsa-fieldLabel" }, "受管权限档"),
					h("span", { className: "dsa-fieldHint" }, "只接管勾选的权限档；通常只勾「自动审批」。只读／工作区写／完全权限默认不接管。")),
				list.length === 0
					? h("div", { className: "dsa-readonly" }, "宿主没有返回权限目录；保存过的档仍会显示在这里。")
					: shownList.length === 0
						? h("div", { className: "dsa-readonly" }, "没有可接管的权限档；内置只读／工作区写／完全权限默认不接管。")
						: null,
				...shownList.map(option => h("div", { key: option.name, className: "dsa-item dsa-field dsa-presetOption" },
					h("div", { className: "dsa-fieldText" },
						h("span", { className: "dsa-fieldLabel" }, presetLabel(option.name, option.label || option.name))),
					h(Switch, {
						id: `frame-gated-${option.name}`,
						checked: selected.includes(option.name),
						label: "",
						disabled,
						onChange: on => toggle(option.name, on),
					}))));
		}

		/** 错误只停在悬浮条上一小会儿：一直挂着，人会以为页面卡死了。 */
		let errorClearTimer = null;

		function ConfigPage({ view, form }) {
			if (view !== "page") return null;
			const state = form?.state;
			const usable = state?.status === "ready" && state.value !== undefined && state.writable !== false
				&& typeof form.mutate === "function";
			const stored = usable ? state.value : {};
			const [draft, setDraft] = react.useState(() => draftOf(stored));
			const [busy, setBusy] = react.useState(false);
			const [message, setMessage] = react.useState("");
			const [error, setError] = react.useState("");
			// 失败提示三秒后自己收走：它不走，悬浮条就一直是红的，人以为卡住了。
			const flashError = text => {
				setError(text);
				if (errorClearTimer !== null) clearTimeout(errorClearTimer);
				errorClearTimer = setTimeout(() => { errorClearTimer = null; setError(""); }, 3000);
			};
			// 宿主存的是密文：解开后的那一份只用于比较「有没有真的改动」，
			// 不然每次保存都会把整张敏感表重封一遍。
			const [storedOpen, setStoredOpen] = react.useState(null);
			const signature = JSON.stringify(stored);
			react.useEffect(() => {
				if (busy) return undefined;
				const next = draftOf(JSON.parse(signature));
				setDraft(next);
				if (!hasSealedRows(next.sensitiveRules)) {
					setStoredOpen(null);
					return undefined;
				}
				let alive = true;
				codecSensitiveRows("open", next.sensitiveRules)
					.then(opened => {
						if (!alive) return;
						setStoredOpen(opened);
						// 只换回还没被用户动过的行：密文原样留着、已被改过的明文不覆盖。
						setDraft(current => ({
							...current,
							sensitiveRules: (Array.isArray(current.sensitiveRules) ? current.sensitiveRules : []).map(
								(row, at) => isSealedValue(row?.match) && opened[at] !== undefined
									? { ...row, match: opened[at].match }
									: row),
						}));
					})
					.catch(cause => {
						if (alive) setError(`敏感规则读不出来：${String(cause?.message ?? cause)}`);
					});
				return () => { alive = false; };
			}, [signature, busy]);
			const [filters, setFilters] = react.useState({ range: "7d", decision: "", layer: "", category: "", q: "", offset: 0,
				// 人工答复是这张页的正事，默认就显示；启动／配置两类是簿记，默认收起。
				hideBoot: true, hideConfig: true, hideHuman: false });
			const [anchor, setAnchor] = react.useState(() => Date.now());
			const [audit, setAudit] = react.useState({
				status: "loading", entries: [], matched: null, total: null, segments: 0, chain: null, error: "",
			});
			const [auditTick, setAuditTick] = react.useState(0);
			const [clearing, setClearing] = react.useState(false);
			const [confirmClear, setConfirmClear] = react.useState(false);
			const query = auditQuery(filters, anchor);
			react.useEffect(() => {
				// 换筛选先清空条数，等这一轮计数回来；列表回调保留已到的计数，不许覆盖回 null。
				setAudit(current => ({ ...current, status: "loading", matched: null, total: null, error: "" }));
				// 两段式：列表先出，条数后补（见 loadAudit）。
				return loadAudit(query, "", {
					list: body => setAudit(current => ({
						status: "ready",
						entries: Array.isArray(body.entries) ? body.entries : [],
						matched: current.matched,
						total: current.total,
						segments: Number(body.segments ?? 0),
						chain: body.chain ?? null,
						error: "",
					})),
					counts: count => setAudit(current => count === null
						? current
						: { ...current, matched: Number(count.matched ?? 0), total: Number(count.total ?? 0),
							segments: Number(count.segments ?? current.segments) }),
					fail: cause => setAudit(current => ({ ...current, status: "failed", entries: [],
						matched: null, total: null, error: String(cause?.message ?? cause) })),
				});
			}, [query, auditTick]);
			const refreshAudit = () => {
				setAnchor(Date.now());
				setAuditTick(tick => tick + 1);
			};
			// 敏感信息表：读一次、动作后再读一次（回写开关与删除都改的是宿主侧那张表）。
			const [secrets, setSecrets] = react.useState({ status: "loading", entries: [], revealed: {}, ignored: [], autoRestore: false, limits: null, error: "" });
			const [secretsTick, setSecretsTick] = react.useState(0);
			const [confirmClearSecrets, setConfirmClearSecrets] = react.useState(false);
			// 批量删除：勾选态按 token 记（列表刷新会重排，按行号记会勾错人）。
			const [pickedSecrets, setPickedSecrets] = react.useState({});
			const [confirmRemoveSecrets, setConfirmRemoveSecrets] = react.useState(false);
			// 标为误报是不可逆的口子（模型从此看到原文），跟删除一样要走二次确认。
			const [confirmFalseSecrets, setConfirmFalseSecrets] = react.useState(false);
			react.useEffect(() => {
				setSecrets(current => ({ ...current, status: "loading", error: "" }));
				fetch(SECRETS_ROUTE, { credentials: "same-origin", cache: "no-store" })
					.then(response => {
						if (!response.ok) throw new Error(`HTTP ${response.status}`);
						return response.json();
					})
					.then(body => {
						if (body?.ok !== true) throw new Error(body?.error ?? "宿主读敏感表失败");
						const rows = Array.isArray(body.entries) ? body.entries : [];
						setSecrets(current => ({
							status: "ready",
							entries: rows,
							revealed: current.revealed,
							// 已标误报：只有 token、分类、字数、时刻——宿主不回明文，这里也没有可泄露的。
							ignored: Array.isArray(body.ignored) ? body.ignored : [],
							autoRestore: body.autoRestore === true,
							limits: body.limits ?? null,
							error: "",
						}));
						// 删掉的条目不该留在勾选里：下一次刷新按现存的表收一遍。
						const alive = new Set(rows.map(row => row.token));
						setPickedSecrets(current => Object.fromEntries(
							Object.keys(current).filter(token => alive.has(token)).map(token => [token, true])));
					})
					.catch(cause => setSecrets(current => ({ ...current, status: "failed", entries: [], error: String(cause?.message ?? cause) })));
			}, [secretsTick]);
			// 只问不刷新：明文搜索每打一个字就来一次，走 postSecrets 会把整表重读一遍（还顺带重排选中）。
			// quiet＝失败不把整页打成「读不到敏感表」——搜索失败只该是搜索没结果，不该吓人。
			const askSecrets = async (payload, quiet) => {
				try {
					const response = await fetch(SECRETS_ROUTE, {
						method: "POST", credentials: "same-origin", cache: "no-store",
						headers: { "content-type": "application/json" }, body: JSON.stringify(payload),
					});
					const body = await response.json();
					if (body?.ok !== true) throw new Error(body?.error ?? `HTTP ${response.status}`);
					return body;
				}
				catch (cause) {
					if (quiet !== true)
						setSecrets(current => ({ ...current, status: "failed", error: String(cause?.message ?? cause) }));
					return false;
				}
			};
			const postSecrets = async payload => {
				const body = await askSecrets(payload);
				if (body !== false)
					setSecretsTick(tick => tick + 1);
				return body;
			};
			// 明文搜索：页面只有前四字，后半段只能问宿主；回话是命中的 token，不是明文。
			const searchSecrets = async keyword => {
				const body = await askSecrets({ search: keyword }, true);
				return body === false ? [] : (Array.isArray(body.tokens) ? body.tokens : []);
			};
			// 主动登记：错误文案要留在面板上（少于 6 个字、表写不下去），所以不走统一的「整页报错」。
			const addSecret = async (plain, label) => {
				try {
					const response = await fetch(SECRETS_ROUTE, {
						method: "POST", credentials: "same-origin", cache: "no-store",
						headers: { "content-type": "application/json" },
						body: JSON.stringify({ add: true, plain, label }),
					});
					const body = await response.json();
					if (body?.ok !== true)
						return { ok: false, error: String(body?.error ?? `HTTP ${response.status}`) };
					setSecretsTick(tick => tick + 1);
					return { ok: true, token: body.token };
				}
				catch (cause) {
					return { ok: false, error: String(cause?.message ?? cause) };
				}
			};
			const revealSecret = async token => {
				try {
					const response = await fetch(`${SECRETS_ROUTE}?token=${encodeURIComponent(token)}`,
						{ credentials: "same-origin", cache: "no-store" });
					const body = await response.json();
					if (body?.ok !== true || typeof body.plain !== "string") throw new Error(body?.error ?? "读不到");
					setSecrets(current => ({ ...current, revealed: { ...current.revealed, [token]: body.plain } }));
				}
				catch {
					// 取不到明文就在原处留头 4 字，不弹错误条打断整页。
				}
			};
			// 批量揭示：一次取回所选几条。走一条 POST、落一条台账——逐条发请求会让五十条
			// 变成五十笔账，账本比表还长。上限与服务端同一个数（50）。
			const revealSecrets = async tokens => {
				const list = [...new Set((Array.isArray(tokens) ? tokens : [])
					.filter(item => typeof item === "string" && item !== ""))].slice(0, 50);
				if (list.length === 0) return;
				try {
					const response = await fetch(SECRETS_ROUTE, {
						method: "POST", credentials: "same-origin", cache: "no-store",
						headers: { "content-type": "application/json" },
						body: JSON.stringify({ reveal: list }),
					});
					const body = await response.json();
					if (body?.ok !== true) throw new Error(body?.error ?? "读不到");
					const plains = body?.plains ?? {};
					setSecrets(current => ({ ...current, revealed: { ...current.revealed, ...plains } }));
				}
				catch {
					// 同单条：取不到就保持头 4 字，不打断整页。
				}
			};
			const onFilter = patch => setFilters(current => ({ ...current, ...patch, offset: patch.offset === undefined ? 0 : patch.offset }));
			const exportAudit = async format => {
				try {
					setError("");
					const response = await fetch(`${AUDIT_EXPORT_ROUTE}?${auditQuery(filters, anchor)}&format=${format}`,
						{ credentials: "same-origin", cache: "no-store" });
					if (!response.ok) throw new Error(`HTTP ${response.status}`);
					const text = await response.text();
					const type = format === "md" ? "text/markdown" : "application/x-ndjson";
					const href = URL.createObjectURL(new Blob([text], { type: `${type};charset=utf-8` }));
					const link = document.createElement("a");
					link.href = href;
					link.download = `auto-approval-frame-audit-${new Date().toISOString().slice(0, 10)}.${format === "md" ? "md" : "jsonl"}`;
					document.body.appendChild(link);
					link.click();
					link.remove();
					URL.revokeObjectURL(href);
					setMessage(`已导出 ${format === "md" ? "Markdown" : "JSONL"}`);
				}
				catch (cause) {
					setError(String(cause?.message ?? cause));
				}
			};
			const clearAudit = async () => {
				setClearing(true);
				setError("");
				try {
					const response = await fetch(AUDIT_CLEAR_ROUTE, { method: "POST", credentials: "same-origin", cache: "no-store" });
					if (!response.ok) throw new Error(`HTTP ${response.status}`);
					const body = await response.json();
					if (body?.ok !== true) throw new Error(body?.error ?? "清空失败");
					setMessage("审计已清空（保留清空标记）");
					setConfirmClear(false);
					refreshAudit();
				}
				catch (cause) {
					setError(String(cause?.message ?? cause));
				}
				finally {
					setClearing(false);
				}
			};
			const [frame, setFrame] = react.useState({
				status: "idle", rows: {}, trusted: [], dshOpen: [], rejected: [],
				gatedPresets: [], missingGatedPresets: [], presetOptions: [], presetSurfaceMissing: false,
			});
			// 比较与撤销共用宿主实际存的这一份。过期预设由宿主加载时自愈清盘，页面不再
			// 替它做隐藏或代生成保存 op——这里只反映宿主已经存下的东西。
			const storedCompare = storedOpen === null ? stored : { ...stored, sensitiveRules: storedOpen };
			const ops = usable ? opsFrom(draft, storedCompare) : [];
			const set = (key, value) => setDraft(current => ({ ...current, [key]: value }));
			// 每面一颗「恢复默认」。只改草稿——还没保存时，页尾那颗「撤销」就能整份
			// 退回宿主存的那一份；保存后只是少了这几行覆盖，出厂表自己在 policy 侧补回。
			const resetPlane = plane => set(RULE_KEY_OF[plane], restorePlaneRows(draft[RULE_KEY_OF[plane]]));
			const [frameTick, setFrameTick] = react.useState(0);
			const [openAdvanced, setOpenAdvanced] = react.useState({});
			const [planeView, setPlaneView] = react.useState(null);
			const [defaults, setDefaults] = react.useState({
				single: "ask", file: { read: "ask", write: "ask", delete: "ask" },
				network: { download: "ai", "remote-read": "ai", upload: "ask", "remote-exec": "ask" },
			});
			// 明文摊开只在「正看着」的时候算数。批量揭示一次摊开几十条，摊着不管比单条危险得多——
			// 屏幕上那一片真值，谁路过都看得见。三条收法：30 秒、切到别的标签页、离开这一面。
			// 收起动作放在这一层而不是表里：明文本来就存在这个 state 里，收回只改它自己，
			// 不用把「清哪几条」从子组件再传上来（子组件拿到的回调每次渲染都换身份，
			// 塞进 effect 的 deps 会让计时器被反复重置，永远等不到 30 秒）。
			const collapseRevealed = tokens => setSecrets(current => {
				const revealed = { ...current.revealed };
				let touched = false;
				for (const token of tokens) {
					if (revealed[token] === undefined)
						continue;
					delete revealed[token];
					touched = true;
				}
				return touched ? { ...current, revealed } : current;
			});
			const revealedKey = Object.keys(secrets.revealed ?? {}).join(" ");
			react.useEffect(() => {
				if (revealedKey === "")
					return undefined;
				const mine = revealedKey.split(" ");
				const timer = globalThis.setTimeout(() => collapseRevealed(mine), 30000);
				// 切到后台就收：明文留在看不见的标签页里，等于谁翻到那页都能读。
				const onVisibility = () => {
					if (globalThis.document?.visibilityState === "hidden")
						collapseRevealed(mine);
				};
				globalThis.document?.addEventListener?.("visibilitychange", onVisibility);
				return () => {
					globalThis.clearTimeout(timer);
					globalThis.document?.removeEventListener?.("visibilitychange", onVisibility);
				};
			}, [revealedKey]);
			// 离开这一面（或压根没在这一面）就收：切走再回来，不该还是那一片真值。
			react.useEffect(() => {
				if (planeView !== "secrets")
					collapseRevealed(Object.keys(secrets.revealed ?? {}));
			}, [planeView]);
			react.useEffect(() => settingsStylesheet(), []);
			// 图标注入健康状态一变就重渲染一次：失效那条横幅不该等下次保存才出现。
			react.useEffect(() => {
				// 两面都要在：只加得上的面撤不掉，卸载时会在注入的源码里抛错。
				if (typeof globalThis.addEventListener !== "function" || typeof globalThis.removeEventListener !== "function") return undefined;
				const onHealth = () => setFrameTick(tick => tick + 1);
				globalThis.addEventListener(ICON_HEALTH_EVENT, onHealth);
				return () => globalThis.removeEventListener(ICON_HEALTH_EVENT, onHealth);
			}, []);
			react.useEffect(() => {
				let alive = true;
				setFrame(current => ({ ...current, status: "loading" }));
				fetch(FRAME_ROUTE, { credentials: "same-origin", cache: "no-store" })
					.then(response => {
						if (!response.ok) throw new Error(`HTTP ${response.status}`);
						return response.json();
					})
					.then(body => {
						if (!alive) return;
						if (body?.ok !== true) throw new Error(body?.error ?? "宿主未提供判定链接口");
						setFrame({
							status: "ready",
							gatedPresets: Array.isArray(body.gatedPresets) ? body.gatedPresets : [],
							missingGatedPresets: Array.isArray(body.missingGatedPresets) ? body.missingGatedPresets : [],
							presetOptions: Array.isArray(body.presetOptions) ? body.presetOptions : [],
							presetSurfaceMissing: body.presetSurfaceMissing === true,
								rows: body.rows ?? {},
							trusted: Array.isArray(body.trusted) ? body.trusted : [],
							dshOpen: Array.isArray(body.dshOpen) ? body.dshOpen : [],
							rejected: Array.isArray(body.rejected) ? body.rejected : [],
							error: "",
						});
					})
					.catch(cause => {
						if (alive) setFrame(current => ({ ...current, status: "failed", error: String(cause?.message ?? cause) }));
					});
				return () => { alive = false; };
			}, [frameTick]);
			// 模型目录只在选了「指定预设」时读一次（宿主侧读 profile，不走网络）。
			// 注意：这里**不能**返回清理函数——依赖里有 models.status，把状态改成 loading 会立刻重跑本
			// effect 并触发上一次的清理，那个 alive=false 会把在途响应丢掉，页面就永远停在「正在读取」。
			const [models, setModels] = react.useState({ status: "idle", groups: [], failures: [], error: "" });
			react.useEffect(() => {
				if (draft.reviewerSource !== "preset" || models.status !== "idle") return undefined;
				setModels(current => ({ ...current, status: "loading" }));
				fetch(MODELS_ROUTE, { credentials: "same-origin", cache: "no-store" })
					.then(response => {
						if (!response.ok) throw new Error(`HTTP ${response.status}`);
						return response.json();
					})
					.then(body => {
						if (body?.ok !== true) throw new Error(body?.error ?? "宿主未提供模型目录接口");
						setModels({
							status: "ready",
							groups: Array.isArray(body.groups) ? body.groups : [],
							failures: Array.isArray(body.failures) ? body.failures : [],
							note: typeof body.note === "string" ? body.note : "",
							error: "",
						});
					})
					.catch(cause => setModels({ status: "failed", groups: [], failures: [], note: "", error: String(cause?.message ?? cause) }));
			}, [draft.reviewerSource, models.status]);
			const jump = card => {
				const node = document.getElementById(`frame-card-${card}`);
				node?.scrollIntoView?.({ behavior: "smooth", block: "start" });
			};
			const save = async () => {
				setBusy(true);
				setError("");
				setMessage("");
				try {
					const sealedOps = await sealOpsForSave(ops);
					// 这个通道失败**不抛错**：`mutate` 的契约是返回布尔，宿主 `ok:false` 时自己
					// 重读一遍就 `return false`，报错原文根本到不了这里。以前不看返回值 ⇒ 被拒也
					// 照报「已保存 N 项」，紧接着重读又把值打回旧值，人看到的是假成功加回退。
					const accepted = await form.mutate(sealedOps);
					if (accepted !== true) {
						const cap = FIELDS.find(field => field.key === "evidenceBudget")?.max;
						const overBudget = sealedOps.some(op => op?.path?.[0] === "evidenceBudget"
							&& typeof op.value === "number" && typeof cap === "number" && op.value > cap);
						flashError(overBudget
							? `证据预算最多 ${cap} 字符，这次没保存；值仍是上次存下的那份`
							: "这次保存没被宿主接受，值仍是上次存下的那份");
						return;
					}
					setMessage(`已保存 ${sealedOps.length} 项`);
					setFrameTick(tick => tick + 1);
				}
				catch (cause) {
					flashError(String(cause?.message ?? cause));
				}
				finally {
					setBusy(false);
				}
			};
			return h("div", { className: "dsa-page" },
				h("div", { className: "dsa-pageHead" },
					h("div", { className: "dsa-pageTitle" }, "自动审批框架"),
					h("div", { className: "dsa-pageDesc" },
						"本页只配 DSH 的「自动审批」这一档。一次调用依次经过下面几步：前一步没给出结论，才轮到下一步。点一格跳到对应卡片。"),
					h(Ladder, { onJump: jump }),
					h(DryRun)),
				usable ? null : h("div", { className: "dsa-notice" },
					"配置暂不可读（该 profile 未激活本插件）。页面只展示，不接收写入。"),
				...SECTIONS.map(section => {
					// 依赖没满足的字段整行消失（不是灰着留着）：灰留着还是占视线，
					// 而「跟随会话」时那两行手填根本不该被看见。
					const gate = field => field.dependsOn === undefined || draft[field.dependsOn.key] === field.dependsOn.value;
					// 挑模型那一行与手填那两行是同一件事的两种落法，永远只出现一种：
					// 目录读得到（或正在读）⇒ 下拉；读失败或空目录 ⇒ 退回手填 Provider／Model。
					const fallbackShown = models.status === "failed"
						|| (models.status === "ready" && models.groups.length === 0);
					const listed = field => field.type === "modelPicker"
						? fallbackShown !== true
						: field.fallbackOnly !== true || fallbackShown === true;
					const visible = field => field.advanced !== true && field.type !== "rules" && field.head !== true
						&& gate(field) && listed(field);
					const plain = section.fields.filter(visible);
					const advanced = section.fields.filter(field => field.advanced === true && field.type !== "rules");
					const expanded = openAdvanced[section.id] === true;
					const shown = expanded ? section.fields.filter(field => gate(field) && listed(field)) : plain;
					const steps = LADDER.filter(item => item.card === section.id).map(item => item.step);
					const headField = section.fields.find(field => field.head === true);
					const counts = Object.fromEntries(RULE_KEYS.map(item => [item.plane, valueOf({ type: "rules", plane: item.plane }, draft[item.key]).length]));
					const body = section.id === "rules"
						// 安全规则卡只认它那四张表；敏感面与敏感信息的两张视图归敏感保护卡，
						// 否则点开「敏感信息」会在这里拿一张不属于本卡的平面去画明细（meta 直接没有）。
						? (RULE_KEYS.some(item => item.plane === planeView)
							? h(RuleDetail, {
								plane: planeView,
								rows: draft[RULE_KEY_OF[planeView]],
								defaults,
								onDefaults: setDefaults,
								frame,
								disabled: !usable || busy,
								onChange: value => set(RULE_KEY_OF[planeView], value),
								onBack: () => setPlaneView(null),
								onReset: () => resetPlane(planeView),
								// 「这一格只改了草稿、还没写盘」那句回话只在真有欠账时挂出来。
								dirty: ops.length > 0,
							})
							: h(RuleSummary, {
									planes: RULE_KEYS.map(item => ({ ...PLANES[item.plane], key: item.key, plane: item.plane })),
									counts,
									onReset: resetPlane,
									presets: Object.fromEntries(RULE_KEYS.map(item => [
										item.plane, (frame.rows?.[item.plane] ?? []).filter(item2 => item2.preset !== "").length,
									])),
									onOpen: setPlaneView,
								}))
						: h("div", { className: "dsa-body" },
							...shown.map((field, index) => {
								const marked = { ...field, __index: index, __count: shown.length };
								if (field.type === "presetPicker")
									return h(PresetPicker, {
										key: field.key,
										options: frame.presetOptions,
										value: draft[field.key],
										disabled: !usable || busy,
										onChange: value => set(field.key, value),
									});
								if (field.type === "modelPicker")
									return h(ModelPickerRow, {
										key: "model-picker",
										state: models,
										provider: draft.reviewerProvider,
										model: draft.reviewerModel,
										disabled: !usable || busy,
										onPick: (provider, model) => {
											// 一次点选写两枚键（两枚都是 volatile，走同一条 mutate 通道）。
											set("reviewerProvider", provider);
											set("reviewerModel", model);
										},
									});
								return h(FieldRow, {
									key: field.key,
									field: marked,
									value: draft[field.key],
									stored,
									draft,
									disabled: !usable || busy,
									onChange: value => set(field.key, value),
								});
							}),
// 目录读不到时把原因写在卡里：此时下拉已退成手填两行，不写就没人知道为什么。
							section.id === "review" && models.status !== "loading"
								&& (models.status === "failed" || models.groups.length === 0)
								? h("div", { className: "dsa-readonly" },
									`没读到宿主配好的模型（${models.error || models.note || "宿主未提供该接口"}），请手填下面两项。`)
								: null,
							section.id === "preset" && Array.isArray(frame.missingGatedPresets) && frame.missingGatedPresets.length > 0
								? h("div", { className: "dsa-notice" },
									`受管权限档 ${frame.missingGatedPresets.join("、")} 不在宿主当前权限表里：本插件不会接管任何会话。把下面这段加进你 profile 的 permission.presets（保留已有档），或把 gatedPresets 改成宿主已有的档，重启后生效。`,
									h("pre", { className: "dsa-noticeCode" },
										`- id: permission\n  config:\n    presets:\n${frame.missingGatedPresets
											.map(name => `      ${name}:\n        sandbox: danger-full-access\n        approval: ask`)
											.join("\n")}`))
								: null,
							// 两条可见性横幅：预设面缺失＝判定整条退化；图标注入失效＝宿主界面改版。
							// 二者过去都是静默的——页面照旧、什么也不报，用户看不出插件已经退化。
							section.id === "preset" && frame.presetSurfaceMissing === true
								? h("div", { className: "dsa-notice" },
									"宿主没有公开的预设读取面：本插件判不出会话当前在哪个权限档，调用全部交回人工（不会少拦，只会多交人）。")
								: null,
							section.id === "preset" && iconHealth.hostFound === true && iconHealth.injected === false
								? h("div", { className: "dsa-notice" },
									"图标注入失效：宿主的权限控件在，盾牌图标没上去（宿主界面改版所致）。不影响判定，只影响权限表里「自动审批」那一项少了标记。")
								: null,
							// 受管档与调试开关都不在页面上出现：档归插件自己，改它只能走 profile。
							null,
							section.id !== "sensitive" ? null
							: planeView === "sensitive"
								? h(RuleDetail, {
									plane: "sensitive",
									rows: draft.sensitiveRules,
									defaults,
									onDefaults: setDefaults,
									frame,
									embedded: true,
									disabled: !usable || busy,
									onChange: value => set("sensitiveRules", value),
									onBack: () => setPlaneView(null),
									onReset: () => resetPlane("sensitive"),
								})
								: planeView === "secrets"
									? h(SecretVault, {
										key: "secrets-vault",
										secrets,
										onReveal: revealSecret,
										onRevealMany: revealSecrets,
										onHide: token => setSecrets(current => {
											const revealed = { ...current.revealed };
											delete revealed[token];
											return { ...current, revealed };
										}),
										onRestore: (token, restore) => postSecrets({ token, restore }),
										onGrant: payload => postSecrets({ grant: true, purpose: "tool-write", ...payload }),
										onRemove: token => postSecrets({ token, remove: true }),
										onClear: async () => {
											await postSecrets({ clear: true });
											setConfirmClearSecrets(false);
										},
										confirmClear: confirmClearSecrets,
										onConfirmClear: setConfirmClearSecrets,
										picked: pickedSecrets,
										onPick: token => setPickedSecrets((current) => {
											const next = { ...current };
											if (next[token] === true) delete next[token];
											else next[token] = true;
											return next;
										}),
										// 连选：一次把一段（或一整页筛选结果）设成同一个值。
										// 逐条 toggle 会得到交错的一排，所以这里给的是「设值」而不是「取反」。
										// 「全选可见」也走这一条：整表的 shift 连选与全选按钮是同一个动作。
										onPickMany: (tokens, value) => setPickedSecrets((current) => {
											const next = { ...current };
											for (const token of Array.isArray(tokens) ? tokens : []) {
												if (value === true) next[token] = true;
												else delete next[token];
											}
											return next;
										}),
										onSearchPlain: searchSecrets,
										onAdd: addSecret,
										onRemovePicked: async () => {
											const tokens = Object.keys(pickedSecrets);
											if (tokens.length === 0) {
												setConfirmRemoveSecrets(false);
												return;
											}
											// 一次请求删完：N 条不是 N 次落盘，失败就原样留着勾选，让人能重试。
											const removed = await postSecrets({ remove: true, tokens });
											if (removed !== false)
												setPickedSecrets({});
											setConfirmRemoveSecrets(false);
										},
										confirmRemove: confirmRemoveSecrets,
										onConfirmRemove: setConfirmRemoveSecrets,
										// 标为误报：一次请求记完并清掉那几条；勾选跟着清空（它们已经不在表里了）。
										onMarkFalse: async tokens => {
											const list = Array.isArray(tokens) ? tokens : [];
											if (list.length === 0) {
												setConfirmFalseSecrets(false);
												return;
											}
											const done = await postSecrets({ ignore: list });
											if (done !== false) {
												setPickedSecrets(current => {
													const next = { ...current };
													for (const token of list) delete next[token];
													return next;
												});
											}
											setConfirmFalseSecrets(false);
										},
										confirmFalse: confirmFalseSecrets,
										onConfirmFalse: setConfirmFalseSecrets,
										onUnmarkFalse: token => postSecrets({ unignore: [token] }),
										onBack: () => setPlaneView(null),
									})
									: h(RuleSummary, {
										// 一卡两行，平行同形：**检测规则**（认形状）与**敏感信息**（记占位符）。
										// 它们同属「敏感保护」这一件事的两半，拆成两张卡就看不出是一对。
										planes: [
											{ ...PLANES.sensitive, key: "sensitiveRules", plane: "sensitive" },
											{
												plane: "secrets", key: "secrets", title: "敏感信息",
												desc: "脱敏遮出来的占位符都记在这里，可显示明文、可开关回写、可清空。",
											},
										],
										counts: {
											sensitive: (Array.isArray(frame?.rows?.sensitive) && frame.rows.sensitive.length > 0
												? frame.rows.sensitive.length
												: valueOf({ type: "rules", plane: "sensitive" }, draft.sensitiveRules).length),
											secrets: (secrets.entries ?? []).length,
										},
										onReset: resetPlane,
										presets: { sensitive: (frame?.rows?.sensitive ?? []).filter(item => item.preset !== "").length },
										onOpen: setPlaneView,
									}),
							advanced.length === 0 ? null : h("button", {
								type: "button", className: "dsa-advBtn",
								onClick: () => setOpenAdvanced(current => ({ ...current, [section.id]: !(current[section.id] === true) })),
							}, expanded ? `▲ 收起高级项（${advanced.length} 项）` : `▼ 高级（${advanced.length} 项）`));
					return h("div", {
						key: section.id, id: `frame-card-${section.id}`, className: "dsa-card",
					},
						h("div", { className: "dsa-cardHead" },
							h("span", { className: "dsa-cardBar" }),
							h("span", { className: "dsa-cardTitle" }, section.title),
							steps.length > 0 ? h("span", { className: "dsa-cardBadge" }, `链上第 ${steps.join("、")} 步`) : null,
							// 卡头右侧＝这张卡的总闸，不为它单开一行
							headField === undefined ? null : h("span", { className: "dsa-cardSwitch" },
								h("span", { className: "dsa-cardSwitchLabel", title: headField.hint }, headField.label),
								h(Switch, {
									id: `frame-card-switch-${headField.key}`,
									checked: draft[headField.key] === true, label: "", disabled: !usable || busy,
									onChange: value => set(headField.key, value),
								})),
						),
						h("div", { className: "dsa-cardDesc" }, section.desc),
						body,
						section.id === "audit" ? h(AuditCenter, {
							key: `${section.id}-audit`,
							audit,
							filters,
							onFilter,
							onRefresh: refreshAudit,
							onExport: exportAudit,
							onClear: clearAudit,
							confirmClear,
							onConfirmClear: setConfirmClear,
							clearing,
							// 工具规则表（生效行）用来判按钮是「放行」还是「修改」，并说出它现在的档。
							toolRows: Array.isArray(frame.rows?.tool) ? frame.rows.tool : [],
							// 命令表同理：脚本那一档落在这张表里，按钮要说「放行」还是「修改」。
							commandRows: Array.isArray(frame.rows?.command) ? frame.rows.command : [],
						}) : null);
				}),
				// 有错误时也停在悬浮条上：保存被拒后宿主会重读一遍，草稿跟着回落、待保存项归零，
				// 只按 `ops.length` 判就退回普通行——那行此刻可能在视口外，人只看见「值变回去了」。
				h("div", { className: "dsa-footer" + (ops.length > 0 || error !== "" ? " is-dirty" : "") },
					error ? h("span", { className: "dsa-error" }, error)
						: message ? h("span", { className: "dsa-ok" }, message)
							: h("span", { className: "dsa-status" },
								ops.length > 0 ? `${ops.length} 项待保存` : "没有改动"),
					h(Button, {
						// 撤销要退回「比较用的那一份」：配置原文里敏感规则是密文，而改动是拿解密后的
						// 明文比的。两边基准不同，撤销后草稿变回密文、对照还是明文，永远差一项——
						// 于是按钮一直亮着、点了界面不动，那行还会显示成一串封好的口令。
						variant: "ghost", size: "sm", disabled: ops.length === 0 || busy, onClick: () => setDraft(draftOf(storedCompare)),
					}, "撤销"),
					h(Button, {
						variant: "primary", size: "sm", disabled: !usable || busy || ops.length === 0, onClick: save,
					}, busy ? "保存中…" : `保存${ops.length > 0 ? `（${ops.length}）` : ""}`)));
		}

		// ── 审批卡详情区：命令原文 ＋「AI 解读」按钮 ──────────────────────
		// 宿主只留一个详情位（single），这里用更低优先级压住 ui-chat 的渲染。
		// 两条退路：注册失败就不注册；拿不到命令就主动退位——卡片都回到原样。
		let disposeApprovalDetail = null;

		function approvalCommandOf(root) {
			try {
				const args = JSON.parse(root.argsRaw);
				return typeof args?.command === "string" ? args.command : undefined;
			}
			catch {
				return undefined;
			}
		}

		function ApprovalDetail({ callId, useChat }) {
			const command = useChat(snapshot => {
				for (const node of snapshot.nodes.values()) {
					const root = node.kind === "tool-call" ? node.data?.root : undefined;
					if (root !== undefined && root.callId === callId && !("kind" in root) && root.phase === "start")
						return approvalCommandOf(root);
				}
				return undefined;
			});
			const [phase, setPhase] = react.useState("idle");
			const [text, setText] = react.useState("");
			const [error, setError] = react.useState("");
			// 分区内容（出处／目标／评审原话／评审看到）。卡头只有一行且不认换行，
			// 这四段并进去就折成一团，所以它们从路由按 callId 取，在这里换行铺开。
			const [detail, setDetail] = react.useState(null);
			const [detailSettled, setDetailSettled] = react.useState(false);
			// 命令原文折叠：默认只露两行，点右侧「全文」放全。命令一律排在分区全部条目之后，
			// 位置固定，不随这次判定出现了几类条目上下浮动。
			const [cmdOpen, setCmdOpen] = react.useState(false);
			// 命中规则与命中引文两格共用一个开关：它们是同一份列表的两面（第几条规则、它抓到
			// 哪段原文），分开折会折出「规则展开着、引文还收着」这种对不上的状态。
			const [hitsOpen, setHitsOpen] = react.useState(false);
			// 目标格自己一个开关：命中行展开不该把落点一起摊开，反之亦然——
			// 两格要回答的是两个问题（谁把它抬到这一档 / 它到底动到哪）。
			const [targetsOpen, setTargetsOpen] = react.useState(false);
			react.useEffect(() => {
				if (typeof callId !== "string" || callId === "") {
					setDetailSettled(true);
					return undefined;
				}
				let alive = true;
				(async () => {
					try {
						const response = await fetch(`${CARD_DETAIL_ROUTE}?callId=${encodeURIComponent(callId)}`, {
							credentials: "same-origin",
							cache: "no-store",
						});
						const body = await response.json().catch(() => ({}));
						if (alive && response.ok && body.ok === true) setDetail(body);
					}
					catch {
						// 取不到就保持 null：退回「只有命令原文」的原样，不占位、不报错。
					}
					finally {
						if (alive) setDetailSettled(true);
					}
				})();
				return () => { alive = false; };
			}, [callId]);
			// 命令与分区内容都拿不到 ⇒ 这个位子我们占不住，主动退位，让宿主原有详情回来。
			// 等 detailSettled 再计时：non-bash 工具本来就没有命令，但可能有分区内容。
			react.useEffect(() => {
				if (command !== undefined || detail !== null || !detailSettled) return undefined;
				const timer = setTimeout(() => {
					try {
						disposeApprovalDetail?.();
					}
					catch {
						// 退位失败也不影响审批按钮。
					}
				}, 1500);
				return () => clearTimeout(timer);
			}, [command, detail, detailSettled]);
			const explain = async () => {
				if (phase === "loading" || command === undefined) return;
				setPhase("loading");
				setError("");
				try {
					const response = await fetch(EXPLAIN_COMMAND_ROUTE, {
						method: "POST",
						credentials: "same-origin",
						cache: "no-store",
						headers: { "content-type": "application/json" },
						body: JSON.stringify({ command, callId }),
					});
					const body = await response.json().catch(() => ({}));
					if (!response.ok || body.ok !== true)
						throw new Error(body.error || `HTTP ${response.status}`);
					setText(String(body.text ?? ""));
					setPhase("done");
				}
				catch (failure) {
					setError(String(failure?.message ?? failure).slice(0, 120));
					setPhase("failed");
				}
			};
			if (command === undefined && detail === null) return null;
			// 「它在做什么」：模型先写、人先读的一行。不是灰块里的一格——它比那几格都重要，
			// 单独一行摆在最上面，字号比灰块大一档，标签小一档。
			const doesText = detail === null || typeof detail.does !== "string" ? "" : detail.does.trim();
			// 命令原文折叠：默认只露四行，而且从**第一条真命令**起算。开头连续的
			// `export VAR=…`／`VAR=…` 只是给后面那条命令铺环境，不是这次要批的动作；
			// 先露它们，人看到的第一行就是 `export GIT_SSH_COMMAND=…`，而判定说的是
			// 「远端执行」——卡面自相矛盾，人得先点全文才知道在批什么。
			// 略去只发生在折叠态：展开照旧给全文，并且标题里报出略去了几行，不藏。
			const cmdLines = typeof command === "string" ? command.split("\n") : [];
			const envLines = (() => {
				let at = 0;
				while (at < cmdLines.length && /^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*=/.test(cmdLines[at]))
					at += 1;
				// 整条都是赋值（`FOO=1` 这种）⇒ 一行不略，否则块里会是一片空白。
				return at === cmdLines.length ? 0 : at;
			})();
			const cmdHidden = Math.max(0, cmdLines.length - 4);
			const cmdFoldTitle = envLines > 0
				? `命令原文 · 共 ${cmdLines.length} 行（已略去 ${envLines} 行环境变量）`
				: `命令原文 · 共 ${cmdLines.length} 行`;
			const cmdText = cmdOpen
				? String(command ?? "")
				: (envLines > 0 ? cmdLines.slice(envLines).join("\n") : String(command ?? ""));
			const PLANE_WORD = { file: "文件安全", command: "命令安全", network: "网络安全", tool: "工具规则" };
			const hitRows = detail !== null && Array.isArray(detail.hits)
				? detail.hits.filter(row => row !== null && typeof row === "object" && typeof row.label === "string" && row.label.trim() !== "")
				: [];
			const quoteRows = detail !== null && Array.isArray(detail.quotes) ? detail.quotes : [];
			// 座位号单独一格（跟设置页对照用），行名本身与台账同源、不掺前缀。
			// 结果段不拼「人工」：这张卡本身就是在问人，卡头已经写了需要你确认，
			// 再在命中行尾说一遍「规则结果 人工」等于自己说自己。台账照旧记，审计要看。
			// 结果段照旧拼「｜规则结果 人工」：这是这一行自己的判定档位，不是卡头那句
			// 「需要你确认」的重复——卡头说的是整张卡，这格说的是哪一行把它推到问人。
			// 台账与卡面同一口径，审计和人对着看才不会差一格。
			const ruleLine = row => `${PLANE_WORD[row.plane] ?? ""}「${Number.isInteger(row.seat) ? `第${row.seat}条 ` : ""}${row.label}」${typeof row.result === "string" && row.result !== "" ? `｜规则结果 ${row.result}` : ""}`;
			// 折叠开关：默认只露第一条，点「另有 N 条」就地展开其余几条。
			// 位置：紧跟第一条内容（预览页的形态），**不许**再拿 flex 把它顶到最右——
			// 早先靠 `flex:1 1 auto` 撑开内容、自己贴右边缘，路径一长就折行、按钮被推出视口，
			// 贴到最右、路径一长就把按钮推出视口，等于没写。
			const moreButton = (count, unit = "条", open = hitsOpen, toggle = () => setHitsOpen(value => !value)) => h("button", {
				type: "button",
				onClick: toggle,
				style: {
					flex: "0 0 auto",
					padding: 0,
					border: "none",
					background: "none",
					color: "var(--dsw-alias-label-brand, #4a8fd6)",
					font: "inherit",
					fontSize: 12,
					cursor: "pointer",
					whiteSpace: "nowrap",
				},
			}, open ? "收起 ▾" : `另有 ${count} ${unit} ▸`);
			const foldedList = (rows, render) => h("div", { style: { display: "flex", flexDirection: "column", gap: 2 } },
				h("div", { style: { display: "flex", alignItems: "baseline", gap: 6, flexWrap: "wrap" } },
					h("span", { style: { flex: "0 1 auto", minWidth: 0 } }, render(rows[0], 0)),
					rows.length > 1 ? moreButton(rows.length - 1) : null),
				hitsOpen && rows.length > 1
					? h("div", { style: { display: "flex", flexDirection: "column", gap: 2 } },
						rows.slice(1).map((row, at) => h("div", { key: `more-${at}` }, render(row, at + 1))))
					: null);
			// 命中规则：哪几条行说了话。旧卡没有 hits 数组，退回 detail.rule 那句。
			const hitCell = hitRows.length === 0
				? (typeof detail?.rule === "string" ? detail.rule : "")
				: foldedList(hitRows, row => ruleLine(row));
			// 命中引文：框架实际拆出来的那个东西，原样。与命中规则同一份顺序、同一个开关。
			const quoteCell = quoteRows.length === 0 ? "" : foldedList(quoteRows, (_row, at) => h("span", {
				style: { fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace", wordBreak: "break-all" },
			}, String(quoteRows[at] ?? "").trim()));
			// 目标：一处一行。同一路径的多个动作合成「写＋删」放行首，路径靠左。
			// 旧卡还是字符串或数组，两种都认，不因为改形状就读不出老卡。
			// 折叠：默认只露第一条落点，点「另有 N 处」就地展开。8 个落点全铺会把下面几格
			// 顶出屏幕，人反而先看不见「命令原文」——折叠的数是**动作数**，与 head 的
			// 「本机 N 处」同一个口径（写＋读是一行的两处）；只数行数两边就对不上账。
			const targetCell = (() => {
				const value = detail === null ? undefined : detail.targets;
				if (typeof value === "string") return value;
				if (Array.isArray(value)) return value.join("、");
				if (value === null || typeof value !== "object") return "";
				const head = [];
				if (Number(value.localCount ?? 0) > 0) head.push(`本机 ${value.localCount} 处`);
				if (Array.isArray(value.remoteHosts) && value.remoteHosts.length > 0) head.push(`远端 ${value.remoteHosts.join("、")}`);
				if (head.length === 0) head.push("本机 0 处");
				const items = [];
				for (const item of (Array.isArray(value.localList) ? value.localList : [])) {
					if (item === null || typeof item !== "object") continue;
					const ops = (Array.isArray(item.ops) ? item.ops : []).map(op => String(op));
					items.push({ ops, path: String(item.path ?? ""), weight: Math.max(1, ops.length) });
				}
				for (const path of (Array.isArray(value.remotePaths) ? value.remotePaths : []))
					items.push({ ops: ["远端"], path: String(path), weight: 1 });
				// 非读动作：写／删／改名／销毁／执行。「动」（opClass 没认出来）也算可疑，
				// 但不能顶掉明确的「写」——所以只作次级优先，排在读前面、写后面。
				const NON_READ = new Set(["写", "删", "改名", "销毁", "执行"]);
				// 折叠态默认只露第一条 ⇒ 第一条必须是风险最高的那条，否则 head 写着
				// head 写着「含写 1 处」、人看到的却是一条「读」。
				// 只在展示层定序：台账与 targetCardOf 的顺序一字不动；组内保持台账原序，
				// 「写＋读」这类多动作行按动作数降序，最贵的先露。
				const rankOf = item => {
					const heavy = item.ops.some(op => NON_READ.has(op));
					if (heavy) return 0;
					if (item.ops.includes("动")) return 1;
					return 2;
				};
				const ordered = items
					.map((item, at) => ({ item, at }))
					.sort((a, b) => rankOf(a.item) - rankOf(b.item)
						|| (b.item.ops.length - a.item.ops.length)
						|| (a.at - b.at))
					.map(entry => entry.item);
				// head 必须自己说清有没有非读动作：折叠会把一部分写藏到「另有 N 处」后面，
				// 只看第一条「读」就当成只读，是这张卡最贵的误判。
				const heavyOps = [];
				let heavyCount = 0;
				for (const item of items) {
					const hits = item.ops.filter(op => NON_READ.has(op));
					if (hits.length === 0) continue;
					heavyCount += 1;
					for (const op of hits) if (!heavyOps.includes(op)) heavyOps.push(op);
				}
				if (heavyCount > 0) head.push(`含${heavyOps.join("／")} ${heavyCount} 处`);
				const oneRow = (item, key) => h("div", { key, style: { display: "flex", gap: 8, alignItems: "baseline" } },
					h("span", { style: { flex: "0 0 auto", width: "3.4em", opacity: 0.55, fontSize: 12 } }, item.ops.join("＋")),
					h("span", { style: { flex: "1 1 auto", minWidth: 0, wordBreak: "break-all" } }, item.path));
				const rest = ordered.slice(1);
				// 列表被上限截掉的那些（`localHidden`）也算进来，否则 1＋另外那些 ≠ head 的数字。
				const collapsed = rest.reduce((sum, item) => sum + item.weight, 0) + Number(value.localHidden ?? 0);
				return h("div", { style: { display: "flex", flexDirection: "column", gap: 2 } },
					h("div", { style: { display: "flex", alignItems: "baseline", gap: 6, flexWrap: "wrap" } },
						h("span", null, head.join("｜")),
						collapsed > 0 ? moreButton(collapsed, "处", targetsOpen, () => setTargetsOpen(open => !open)) : null),
					ordered.length > 0 ? oneRow(ordered[0], "target-first") : null,
					targetsOpen && rest.length > 0
						? h("div", { style: { display: "flex", flexDirection: "column", gap: 2 } },
							rest.map((item, at) => oneRow(item, `target-more-${at}`)))
						: null);
			})();
			const sections = detail === null ? [] : [
				["命中规则", hitCell],
				["命中引文", quoteCell],
				["目标", targetCell],
				["评审看到", detail.seen],
				["卡在哪", detail.blocked],
			].filter(([, value]) => (typeof value === "string" ? value.trim() !== "" : value !== null && value !== undefined));
			return h("div", { style: { marginTop: 8, display: "flex", flexDirection: "column", gap: 6 } },
				doesText !== "" ? h("div", { style: { fontSize: 13.5, lineHeight: 1.6, whiteSpace: "pre-wrap", wordBreak: "break-word" } },
					h("span", { style: { opacity: 0.55, fontSize: 12, marginRight: 8 } }, "它在做什么"),
					doesText) : null,
				sections.length > 0 ? h("div", {
					style: {
						display: "grid",
						gridTemplateColumns: "auto 1fr",
						gap: "4px 10px",
						padding: "8px 10px",
						borderRadius: 6,
						background: "rgba(127,127,127,0.06)",
						fontSize: 12,
						lineHeight: 1.6,
					},
				}, sections.flatMap(([label, value]) => [
					h("span", { key: `${label}-k`, style: { opacity: 0.55, whiteSpace: "nowrap" } }, label),
					h("span", { key: `${label}-v`, style: { whiteSpace: "pre-wrap", wordBreak: "break-word" } }, value),
				])) : null,
				command !== undefined ? h("div", {
					style: {
						padding: "8px 10px",
						borderRadius: 6,
						background: "rgba(127,127,127,0.10)",
					},
				},
					h("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, marginBottom: 6 } },
						h("span", { style: { fontSize: 12, opacity: 0.55 } }, cmdOpen ? `命令原文 · 共 ${cmdLines.length} 行` : cmdFoldTitle),
						h("button", {
							type: "button",
							onClick: () => setCmdOpen(open => !open),
							style: {
								padding: 0,
								border: "none",
								background: "none",
								color: "inherit",
								font: "inherit",
								fontSize: 12,
								opacity: 0.7,
								cursor: "pointer",
								whiteSpace: "nowrap",
							},
						}, cmdOpen ? "收起" : (cmdHidden > 0 ? `全文（另 ${cmdHidden} 行）` : "全文"))),
					h("pre", {
						style: {
							margin: 0,
							fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
							fontSize: 12,
							lineHeight: 1.5,
							whiteSpace: "pre-wrap",
							wordBreak: "break-all",
							maxHeight: cmdOpen ? "none" : 74,
							overflow: cmdOpen ? "visible" : "hidden",
						},
					}, cmdText)) : null,
				h("div", { style: { display: "flex", alignItems: "flex-start", gap: 8, flexWrap: "wrap" } },
					h(Button, { variant: "ghost", size: "sm", disabled: phase === "loading", onClick: explain },
						phase === "loading" ? "解读中…" : "AI 解读"),
					phase === "done" ? h("div", { style: { flex: "1 1 240px", fontSize: 12, lineHeight: 1.6, opacity: 0.9 } }, text) : null,
					phase === "failed" ? h("span", { style: { fontSize: 12, opacity: 0.7 } }, `解读失败：${error}`) : null));
		}

		function apply(ctx) {
			hostCtx = ctx;
			ctx.slots.inject("plugins.row.config", () => ctx.slots.register({
				name: "plugins.row.config",
				key: ROW_CONFIG_KEY,
				locale: LOCALE_NS,
			}, ConfigPage));
			ctx.effect(() => installAutoPermissionIcon(globalThis.document), "dsh-auto-approval-frame: preset label, glyph and risk gate");
			// 审批卡详情区：压住 ui-chat 的默认渲染，换成「原文 ＋ AI 解读」。
			// 优先级必须比默认那条小（宿主按升序取第一条），同优先级会冲突。
			try {
				ctx.slots.inject("conversation.approval.detail", () => {
					try {
						disposeApprovalDetail = ctx.slots.register({
							name: "conversation.approval.detail",
							priority: -1,
						}, ApprovalDetail);
						return disposeApprovalDetail;
					}
					catch {
						// 宿主改了插槽契约：不注册，审批卡保持原样。
						return () => {};
					}
				});
			}
			catch {
				// 老宿主没有这个插槽：什么都不做，设置页照常。
			}
			// 会话头的「审计」标签：只列这个会话的判定记录。默认开，设置页-审计中心可关。
			// 宿主只在插槽变更时刷新 tab 列表（ui-conversation 的 refreshViews 订阅 slots），
			// 所以开关不能只改内容——关掉要真的注销这一条，否则标签还在、点进去是空壳。
			try {
				const form = ctx.configForms?.get?.(LOCALE_NS);
				const tabOn = () => form?.getSnapshot?.()?.value?.auditTab !== false;
				ctx.slots.inject("conversation.view", () => {
					let dispose = null;
					const sync = () => {
						if (tabOn()) {
							if (dispose !== null) return;
							try {
								dispose = ctx.slots.register({
									name: "conversation.view",
									id: PLUGIN_NAME,
									order: 31,
									locale: LOCALE_NS,
									label: () => uiText("审计"),
								}, ConversationAudit);
							}
							catch {
								// 宿主改了会话视图契约：不注册，别处照常。
								dispose = null;
							}
							return;
						}
						if (dispose !== null) {
							const off = dispose;
							dispose = null;
							off();
						}
					};
					const unwatch = typeof form?.subscribe === "function" ? form.subscribe(sync) : () => { };
					sync();
					return () => {
						unwatch();
						if (dispose !== null) {
							const off = dispose;
							dispose = null;
							off();
						}
					};
				});
			}
			catch {
				// 宿主没有 configForms / 没有会话视图插槽：不加这个标签，其余照常。
			}
		}

		exports.apply = apply;
		exports.inject = inject;
		exports.name = name;
		return module.exports;
	},
});

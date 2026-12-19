// AI生成
/** * dsh-auto-approval-frame — an interception and audit frame for DeepSeek Harness.
 *
 * One ladder per tool call: 事实取证 → 一张有序表（预设行＋你的行，含「已证明只读」）→
 * AI 快判 → AI 深评 → 人工 → 结果脱敏. The ladder itself lives in
 * `frame/ladder.js` and is shared by this file (real decisions) and the
 * `/explain` route (模拟审批) — there is no second implementation to drift from.
 * Every call, decision and human answer lands in the audit store
 * (day segments, hash chain, manifest, retention); the settings page reads it
 * over a same-origin carrier route.
 *
 * Invariants this file is responsible for:
 *  - a rule row can `deny` or `ask` decisively; `allow` only means "this plane
 *    does not stop it" and the call still faces the fact gate and the AI.
 *  - the human answer is read off the session log (`approval/asked` +
 *    `approval/decided`) and never recomputes facts or grant (see pending.js).
 *  - a grant of `never` does not reach the model.
 *  - ALLOW releases only when grant === 'auto' and mode === 'auto'.
 *  - a release that cannot be written to the audit store is downgraded to an ask.
 *  - when the audit store reports itself unwritable, the downgrade happens at the
 *    entry (deny still denies, releases and asks go to the human) and no review is
 *    paid for, so no ask can be born without a way to reach an outcome (A14 判据 6).
 */
import z from '@deepseek-ai/schemastery';
import { AsyncResource } from 'node:async_hooks';
import { createHash } from 'node:crypto';
import { homedir } from 'node:os';
import { readModelGroups } from './frame/profile.js';
import { join } from 'node:path';
import { decidedRowsOf, projectEvidence } from './frame/evidence.js';
import { basisCheckOf, buildSystemPrompt, checksByOf, contractOf, fastJudgeEligible, mayRelease, parseVerdict, QUESTION_CODES, withAlgorithmSafeguard, withAiConclusion} from './frame/verdict.js';
import { describeAction, explainAction, reviewAction, screenCard} from './frame/review.js';
import { createPendingStore } from './frame/pending.js';
import { createReceiptStore, targetDigestOf } from './frame/receipts.js';
import { traceWorthy, writeTrace } from './frame/trace.js';
import { contentHashOf, createProvenanceStore, isScriptPath } from './frame/provenance.js';
import { scriptOfFacts } from './frame/script-file.js';
import { classOf } from './frame/classkey.js';
import { NUMERIC_SETTINGS } from './frame/config-defaults.js';
import { createAuditStore } from './frame/audit.js';
import { FILE_OPS, NETWORK_OPS, NO_RULE_ROW, RULE_ACTIONS, RULE_PLANES, effectiveRows, openSensitiveRows, pruneStalePresetRows, reasonPlaneOf, reasonText, scanSensitive, sealSensitiveRows, sensitiveRows, toRule, validateRuleRows } from './frame/policy.js';
import { acceptConfigVersion, configVersionOf, migrationNoticeOf, reviewSnapshotOf } from './frame/record.js';
import { TOKEN_PATTERN } from './frame/sensitive.js';
import { createSecretVault } from './frame/vault.js';
import { restoreVaultedWrites } from './frame/restore.js';
import { createSecretTool, SECRET_TOOL_NAME } from './frame/secret-tool.js';
import { ladderRuleCounts, ladderSteps, ladderVerdict, walkLadder } from './frame/ladder.js';
import { askHeadEn, cardReason } from './frame/reason.js';
// 判据 3：发布授权的一次性记账要用同一套匹配逻辑，不在 index 里另写一份。
import { publishAuthorized, publishTargetOf } from './frame/grant.js';
import { authorizationOf, authorityFor, missingGatedPresets, presetSurfaceMissing, resolveRoots, rootSessionId, sessionModelLabel, userIntents } from './frame/gate.js';
import { redactSecrets, sanitizeText, setUserShapes } from './frame/sanitize.js';
import { commandSecretValues, neverReasonFor } from './frame/facts.js';
// 第六条下半段：原话里「200」这类抽不出的写法，由模型提名、卡片指认，模型不落表。
import { netsFromHosts, shouldUnderstand, understandTask } from './frame/understand.js';

export const name = 'dsh-auto-approval-frame';
// `userQuestions` 是命中敏感形状时那张三选一卡片的来源；组合里没有它≠没有敏感保护，
// 那时按各行写死的动作走（询问那一档退回它自己的默认动作），绝不因此放行。
export const inject = ['approval', 'permissionPresets', 'sessions', 'tools', 'llm', 'agents', 'settings', 'userQuestions'];
const SETTINGS_NS = 'auto-approval-frame';
const AUDIT_ROUTE = '/api/auto-approval-frame/audit';
// 只回计数（共 N 条／本会话 N 条／几段）：页面第二段请求用，不读条目、不分组。
const AUDIT_COUNTS_ROUTE = '/api/auto-approval-frame/audit/counts';
const AUDIT_EXPORT_ROUTE = '/api/auto-approval-frame/audit/export';
const AUDIT_CLEAR_ROUTE = '/api/auto-approval-frame/audit/clear';
const EXPLAIN_ROUTE = '/api/auto-approval-frame/explain';
// 审批卡上的「AI 解读」按钮走这里：只解释，不改档位、不放行、不落台账。
const EXPLAIN_COMMAND_ROUTE = '/api/auto-approval-frame/explain-command';
// 审批卡详情区取「命中／目标／评审原话／评审看到」：宿主把 displayReason 只渲染一行且不认换行，
// 这些长内容挤在那行里就是一团。卡头只留性质与原因，余下的按 callId 从这里取。
const CARD_DETAIL_ROUTE = '/api/auto-approval-frame/card-detail';
// 审计卡上的「放行这个工具」：写一行工具规则（只写用户行，预设行不落配置）。
const TOOL_RULE_ROUTE = '/api/auto-approval-frame/tool-rule';
// 脚本行：审计卡上「放行这个脚本」写一行命令规则，行上可选带上「批过的内容」；
// 命令安全表里那一格再点一次就把它去掉（改回只认命令）。同一个入口管两件事，
// 免得「加」在审计、「改」在设置页还各写一套。
const SCRIPT_RULE_ROUTE = '/api/auto-approval-frame/script-rule';
const FRAME_ROUTE = '/api/auto-approval-frame/frame';
const RULES_CODEC_ROUTE = '/api/auto-approval-frame/rules/codec';
const MODELS_ROUTE = '/api/auto-approval-frame/models';
const SECRETS_ROUTE = '/api/auto-approval-frame/secrets';
// 回填授权的用途名（F08）：签发与消费必须同一枚字符串，这里只有一条腿，写死。
const RESTORE_PURPOSE = 'tool-write';
// 台账里那条命令存多少。原来 400 字就砍——把「显示要短」写进了「存储要全」，于是事后复核、
// 台账搜索、导出都只拿得到命令前半段（本机实测 27% 的行顶在这顶帽子上）。改成两万字封顶：
// 常规命令逐字留全，只有把整篇文件正文塞进参数的那种才会被切，切了就写明原文多少字。
const LEDGER_COMMAND_CAP = 20_000;
// 写前「还原吗」连同它的 30 秒等待上限一起移除：那一步的正文参数表随之不再需要。

const DSH_HOME_PATH = () => process.env.DSH_HOME?.trim() || join(homedir(), '.dsh');

const EDITABLE_KEYS = ['enabled', 'mode', 'reviewerSource', 'reviewerProvider', 'reviewerModel',
    'reviewerMaxTokens', 'reviewerTimeoutMs', 'evidenceBudget', 'explainMaxTokens',
    'reviewRules', 'commandRules', 'fileRules', 'networkRules', 'toolRules', 'sensitiveRules',
    'sensitiveDetect', 'autoRestoreSecrets', 'fastJudge', 'fastJudgeMaxTokens', 'fastJudgeTimeoutMs',
    'retentionDays', 'maxTotalBytes', 'maxSegmentBytes', 'auditTab', 'explainNoThinking', 'devTrace'];

// 宿主审批面板的四个结局（`ApprovalOutcome` 是闭合词表）：只有第一个是放行。
const ANSWER_DECISION = {
    'allowed-once': 'approved', rejected: 'rejected', cancelled: 'cancelled', unavailable: 'unavailable',
};
const ANSWER_TEXT = {
    'allowed-once': '同意（仅此一次）', rejected: '拒绝', cancelled: '没答（取消／关窗）', unavailable: '没有应答通道',
};

/** Rows of the rule tables. A file row decides per operation; others use `action`. */
const ruleArray = (plane) => z.array(z.object({
    id: z.string().default(''),
    plane: z.string().default(plane),
    match: z.string().default(''),
    action: z.string().default(''),
    read: z.string().default(''),
    write: z.string().default(''),
    delete: z.string().default(''),
    // 检测规则专用：`preset`＝它盖住的那条预设形状（空＝用户自己加的行）；
    // `enabled:false`＝这一行不表态（预设形状也能关，不必删行、也不会被下次启动复活）。
    preset: z.string().default(''),
    label: z.string().default(''),
    enabled: z.boolean().default(true),
    // 删掉的预设行留在档上（removed:true）＝它不再进生效表；schema 不声明就会被保存时抹掉，
    // 于是「已删除」的下一次启动又活了回来（F13）。
    removed: z.boolean().default(false),
})).default([]);

/** Config keys that hold rule rows rather than plain strings. */
const RULE_KEYS = {
    toolRules: 'tool',
    commandRules: 'command',
    fileRules: 'file',
    networkRules: 'network',
    sensitiveRules: 'sensitive',
};

/** * 规则表变更的**内容**：`keys` 只说得出"哪张表动过"，答不出"哪条 deny 没了、谁被降档"。
 * 台账是追责面，所以必须落到行原文（脱敏＋截断）。预设行的副本按 `preset` 认行，
 * 用户行按 `match` 认行——档位／开关变了算 `changed`，不是"一删一增"。
 */
export function configDiff(before, after, keys) {
    // 一格＝这一行的全部可表达意思（档位、按操作的作用面、开关、删除标记）。
    // 以前预设行只带 `preset` 作 cell：把「已证明只读」从放行改成人工，台账上看不出任何变化
    // ——而恰恰是这种调整最影响安全（F14）。
    const cell = row => JSON.stringify([
        row?.preset !== undefined && row.preset !== '' ? row.preset : null,
        row?.action ?? '', row?.read ?? '', row?.write ?? '', row?.delete ?? '',
        row?.enabled === false ? 'off' : '', row?.removed === true ? 'gone' : '',
    ]);
    // 空标签不是名字：`??` 会把 `label:''` 当值用，行原文就成了空串。
    // 敏感面例外：条件值本身就是秘密，台账里只写标签或序号，绝不写条件（重排那笔同理）。
    const rowText = (row, id, plane) => plane === 'sensitive'
        ? String(row?.label || '自定义敏感规则')
        : String(row?.label || row?.match || id);
    const out = [];
    for (const key of keys) {
        const plane = RULE_KEYS[key];
        if (plane === undefined)
            continue;
        const list = value => Array.isArray(value) ? value : [];
        const prior = new Map(list(before?.[key]).map(row => [String(row?.preset ?? '') !== ''
            ? `preset:${row.preset}` : `match:${plane}:${String(row?.match ?? '')}`, row]));
        const now = new Map(list(after?.[key]).map(row => [String(row?.preset ?? '') !== ''
            ? `preset:${row.preset}` : `match:${plane}:${String(row?.match ?? '')}`, row]));
        for (const [id, row] of prior) {
            if (!now.has(id))
                out.push({ table: key, change: 'removed', row: cell(row), text: rowText(row, id, plane) });
        }
        for (const [id, row] of now) {
            if (!prior.has(id))
                out.push({ table: key, change: 'added', row: cell(row), text: rowText(row, id, plane) });
            else if (cell(prior.get(id)) !== cell(row))
                out.push({
                    table: key, change: 'changed', from: cell(prior.get(id)), to: cell(row),
                    text: rowText(row, id, plane),
                });
        }
        // 纯调序：行没增没减没改档，但「谁先命中」变了——首条命中即停的表里，这就是安全语义变了。
        const was = [...prior.keys()];
        const nowIds = [...now.keys()];
        if (was.length === nowIds.length && was.every((id, at) => nowIds.includes(id))
            && was.some((id, at) => id !== nowIds[at])) {
            // 敏感面的行 id 里带着条件值的哈希前缀，不能直接进台账：按标签／序号说顺序。
            const labelAt = (row, at) => String(row?.label || `第 ${at + 1} 条`);
            out.push({
                table: key, change: 'reordered', text: `${key} 的顺序`,
                from: plane === 'sensitive'
                    ? was.map((id, at) => labelAt(prior.get(id), at)).join(' → ')
                    : was.join(' → '),
                to: plane === 'sensitive'
                    ? nowIds.map((id, at) => labelAt(now.get(id), at)).join(' → ')
                    : nowIds.join(' → '),
            });
        }
    }
    for (const key of keys.filter(name => RULE_KEYS[name] === undefined)) {
        const from = before?.[key];
        const to = after?.[key];
        if (JSON.stringify(from) !== JSON.stringify(to))
            out.push({ table: key, change: 'scalar', from: JSON.stringify(from ?? null), to: JSON.stringify(to ?? null) });
    }
    return out.slice(0, 24).map(item => {
        const redact = value => redactSecrets(sanitizeText(String(value ?? ''), 220));
        return { ...item, table: redact(item.table), text: redact(item.text), row: redact(item.row),
            from: item.from === undefined ? undefined : redact(item.from), to: item.to === undefined ? undefined : redact(item.to) };
    });
}

/** * The three separate scope keys (v0.5.x) are now `allow` / `ask` rows in the
 * file table. Prohibition rows are inserted first so a broad later `allow`
 * subtree cannot shadow them inside the same plane.
 *
 * Migration runs only while the file table is still empty. Once the operator
 * owns rows, the legacy keys are dead text: re-applying them would duplicate
 * rows on every boot and resurrect a row the operator deliberately deleted.
 */
function migrateLegacyScopes(input) {
    // 分块上限已撤：证据只剩「总预算」一条规矩，`blockBudgets` 不再被任何代码读。
    // 留在配置里就是死键——下一个人看见它还会以为它有用，改了也不生效。这里一次性删掉。
    const { blockBudgets: _deadBlocks, ...plain } = input;
    const list = value => (Array.isArray(value) ? value : []).filter(item => typeof item === 'string' && item.trim() !== '');
    const existing = Array.isArray(plain.fileRules) ? plain.fileRules : [];
    if (existing.length > 0) {
        // 已经有自己的表了：旧键只是残留文字，不再参与判定。
        const { trustedDirs, dshOpen, neverAutoExtra, ...rest } = plain;
        return rest;
    }
    const row = (match, action) => ({ match, read: action, write: action, delete: action });
    const legacy = [
        ...list(plain.neverAutoExtra).map(match => row(match, 'ask')),
        // 旧的两个范围键都是「这一层不拦、继续判」＝现在的 `ai` 档（信任声明由 gate 读 ai/release）。
        ...list(plain.trustedDirs).map(match => row(match, 'ai')),
        ...list(plain.dshOpen).map(match => row(match, 'ai')),
    ];
    if (legacy.length === 0)
        return plain;
    const { trustedDirs, dshOpen, neverAutoExtra, ...rest } = plain;
    return { ...rest, fileRules: legacy };
}

/**
 * 数值格一律从 `frame/config-defaults.js` 那张表取：数字（出厂值／下限／上限）在本仓只写一遍。
 * 表里没写 `max` 的键不封顶（两枚字节帽）。
 */
const numericField = key => {
    const { def, min, max } = NUMERIC_SETTINGS[key];
    const field = z.number().default(def).min(min);
    return max === undefined ? field : field.max(max);
};

export const Config = z.object({
    enabled: z.boolean().default(true),
    mode: z.union(['off', 'advise', 'auto']).default('auto'),
    // 这一格页面上没有可选项：本插件出厂就接管自己随包分发的那一档（`auto-approval`），
    // 没有要人挑的东西。要多接管一档或宿主表里根本没有它 ⇒ 只能手改 profile，
    // 设置页那条红横幅就是这么教的（`missingGatedPresets`）。
    gatedPresets: z.array(z.string()).default(['auto-approval']),
    reviewerSource: z.union(['session', 'preset']).default('session'),
    reviewerProvider: z.string().default(''),
    reviewerModel: z.string().default(''),
    reviewerMaxTokens: numericField('reviewerMaxTokens'),
    reviewerTimeoutMs: numericField('reviewerTimeoutMs'),
    evidenceBudget: numericField('evidenceBudget'),
    reviewRules: z.array(z.string()).default([]),
    commandRules: ruleArray('command'),
    fileRules: ruleArray('file'),
    networkRules: ruleArray('network'),
    toolRules: ruleArray('tool'),
    sensitiveRules: ruleArray('sensitive'),
    sensitiveDetect: z.boolean().default(true),
    // 默认开：但「开」只代表允许尝试回写——`restore.js` 的授权判定一个字没放宽，
    // 无证／证不合一律跳过（`sensitive.restore-skipped`），明文不落盘。
    autoRestoreSecrets: z.boolean().default(false),
    fastJudge: z.boolean().default(true),
    fastJudgeMaxTokens: numericField('fastJudgeMaxTokens'),
    fastJudgeTimeoutMs: numericField('fastJudgeTimeoutMs'),
    // 解释调用的输出上限。以前它只以 `config.explainMaxTokens` 的读法活在 review.js 里，
    // schema 没这一格 ⇒ 手填进 profile 也能读（schemastery 不剥未知键），但设置页看不见、
    // 上下限只写在调用点——登记成正式键就是把这条暗路搬到明面上（审查第 6 点）。
    explainMaxTokens: numericField('explainMaxTokens'),
    retentionDays: numericField('retentionDays'),
    maxTotalBytes: numericField('maxTotalBytes'),
    maxSegmentBytes: numericField('maxSegmentBytes'),
    // 会话头上的「审计」标签：默认开。关掉只影响这个入口，台账照写不误。
    auditTab: z.boolean().default(true),
    // 默认开：解释调用选 off 档，但 wire 上写什么由 llm-pi-ai 用户层的
    // reasoningEfforts.off 决定。干净客户端这一格留空 ⇒ 宿主省略字段 ⇒ 服务端
    // 按自己的默认档先跑思维链，一次解读从 0.6 秒涨到 5.7 秒。关掉＝完全不干预。
    explainNoThinking: z.boolean().default(true),
    // 判定存根：默认开。走了弯路的判定（问人／被拒／带 blocker）多写一份本地存根，
    // 记「每个目标被判成读还是写、依据是正文还是兜底」这类中间结论，外加**送审证据原文**，
    // 供事后一条命令查清「当时给他看了什么」。显式关掉才不写；只留三天，不进台账、不进导出。
    // 证据原文里会有脚本正文（正文可见时）——那是留证的代价，不是漏项。
    devTrace: z.boolean().default(true),
    debug: z.boolean().default(false),
});

for (const key of EDITABLE_KEYS)
    Config.dict[key] = Config.dict[key].extra('volatile', true);
/** * What this call is about to do, in the operator's own words. The chain stores
 * parsed targets, but a parsed target list cannot answer the question an audit
 * actually asks — "what was about to happen" — which is why the raw action is
 * carried too, redacted before it is truncated so a token cannot survive a cut.
 */
function actionTextOf(exec) {
    const args = exec?.arguments ?? {};
    const command = typeof args.command === 'string' ? args.command
        : typeof args.cmd === 'string' ? args.cmd
            : undefined;
    return command ?? `${exec?.name ?? '-'} ${JSON.stringify(args)}`;
}

/** A card-owned volatile field arrives as a `{ get }` reference, not a value. */
function unwrapVolatile(value) {
    if (value === null || typeof value !== 'object')
        return value;
    if (typeof value.get === 'function')
        return unwrapVolatile(value.get());
    if (Array.isArray(value))
        return value.map(unwrapVolatile);
    return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, unwrapVolatile(child)]));
}

const AUDIT_FAILURE_LABEL = {
    'audit-lock-busy': '审计锁被占用',
    'tail-unconfirmed': '台账段尾未确认',
    'audit-dir-unwritable': '审计目录不可写',
};

/** 卡片写真实原因：只报"写不进去"等于让人去猜是锁、段尾还是目录。 */
function auditFailureText(result) {
    const reason = typeof result?.reason === 'string' ? result.reason : '';
    if (reason === '')
        return '原因不明';
    return AUDIT_FAILURE_LABEL[reason] ?? reason;
}

function isLoopbackHost(hostname) {
    if (hostname === 'localhost' || hostname === '[::1]' || hostname === '::1')
        return true;
    if (/^\[?::ffff:(?:7f[0-9a-f]{2}:[0-9a-f]{1,4}|127(?:\.\d{1,3}){3})\]?$/i.test(hostname))
        return true;
    const parts = hostname.split('.');
    return parts.length === 4 && parts[0] === '127'
        && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

/** * The ledger route is read by the settings page itself: same-origin over the
 * carrier. A non-HTTP scheme can only come from the carrier, so it counts as
 * loopback; anything else must resolve to loopback and not be cross-site.
 */
function isTrustedLedgerRequest(request) {
    try {
        const url = new URL(request.url);
        const carrierOwned = url.protocol !== 'http:' && url.protocol !== 'https:';
        const authority = carrierOwned ? '127.0.0.1' : (request.headers.get('host') ?? url.host);
        if (authority === '')
            return false;
        const host = new URL(`http://${authority}`);
        if (!isLoopbackHost(host.hostname))
            return false;
        if (request.headers.get('sec-fetch-site') === 'cross-site')
            return false;
        const origin = request.headers.get('origin');
        return origin === null || new URL(origin).host === host.host;
    }
    catch {
        return false;
    }
}

function jsonResponse(status, body) {
    return new Response(JSON.stringify(body), {
        status,
        headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
    });
}

/** The host's live permission catalog, reduced to what the page renders. */
function permissionOptionsOf(permissionPresets) {
    if (typeof permissionPresets?.catalog !== 'function')
        return [];
    try {
        const catalog = permissionPresets.catalog();
        return (Array.isArray(catalog?.options) ? catalog.options : [])
            .map((option) => {
                const name = String(option?.value ?? option?.name ?? '').trim();
                const label = String(option?.name ?? option?.value ?? name).trim();
                const description = String(option?.description ?? '');
                return { name, label, description };
            })
            .filter(option => option.name !== '' && option.name !== 'custom');
    }
    catch {
        return [];
    }
}

/** Query-string view of the audit filters the settings page sends. */
function filtersOf(request) {
    const url = new URL(request.url);
    const number = name => {
        const raw = url.searchParams.get(name);
        if (raw === null || raw === '')
            return undefined;
        const value = Number(raw);
        return Number.isFinite(value) ? value : undefined;
    };
    return {
        from: number('from'),
        to: number('to'),
        decision: url.searchParams.get('decision') ?? '',
        // 层级筛选（AI 快判／AI 深评／内置规则／自定义…）：与「结果」是两把量具，
        // 不能塞进 decision——同一个结果可能来自不同层，混在一起就分不出「谁判的」。
        layer: url.searchParams.get('layer') ?? '',
        category: url.searchParams.get('category') ?? '',
        q: url.searchParams.get('q') ?? '',
        // 会话头的「审计」标签用它只看本会话；全局审计中心不带这个参数，行为不变。
        sessionId: url.searchParams.get('sessionId') ?? '',
        hide: (url.searchParams.get('hide') ?? '').split(',').map(item => item.trim()).filter(Boolean),
        // 分页的默认值与上下界只住在 store.query 一处（offset<0 归 0、limit 夹到 1..500）；
        // 这里再夹一遍就是第二个所有者，两处会漂，而且会改 store 的语义。
        offset: number('offset'),
        limit: number('limit'),
        // 页面第一屏只要列表：带 `counts=0` 就跳过全账计数（那段要读全部分片），
        // 「共 N 条」由第二段轻请求补。默认仍算，导出与其它调用方不受影响。
        counts: url.searchParams.get('counts') !== '0',
    };
}

/** * 宿主组合点返回的形态折成一个词。认不出的一律 `non-decision`——
 * 不能因为下游回了个字符串就替宿主宣布"这是放行"（F10：两个拥有者两套语义）。
 */
const handoffKindOf = value => {
    if (value === undefined || value === null)
        return 'delegated';
    if (typeof value === 'object' && typeof value.kind === 'string')
        return value.kind;
    return 'non-decision';
};

/** * 把工具产物里检测到的段落换成确定性 token——**不只 `type:'text'` 那一格**：
 * 结构化 value、嵌套数组与额外上下文递进来的字符串走同一道投影（F07）。
 * 铸不出 token（映射表写不下去）＝这段遮不掉，绝不能把原文交给模型——
 * 由调用方按 `failed` 走拒绝，不给第二条放行路径。
 * 二进制／编码载荷扫不了，如实计数交给账上写（不假装"全遮了"）。
 */
/** * 扫描的跳过规则按**内容大小**，不按字段名：`data`／`value` 这些名字既可能装 base64 图片，
 * 也常装结构化文本（我第一版按字段名跳，自己的测试用例当场把它打回——`data.list` 里的 key 没遮）。
 * 超长字符串（≥32 KB）几乎必然是二进制／编码载荷或大文件内容：不扫，但如实计数，不假装"全遮了"。
 */
const MAX_SCANNED_CHARS = 32_000;
const tooBigToScan = value => typeof value === 'string' && value.length >= MAX_SCANNED_CHARS;

/** 熵段（高熵令牌行）的固定占位符——遮住，但不铸 token、不进 vault（不可回写）。 */
const ENTROPY_PLACEHOLDER = '[已遮罩:高熵]';

function maskBlocks(blocks, rows, vault, source) {
    const tokens = [];
    // 判过误报却仍被形状命中的段：不遮不铸，但要记账——信息栏据此写「命中误报 + 码」，
    // 不能再写成「结果已脱敏（0 处，已入敏感信息表）」那种自相矛盾的话。
    const falsePositives = [];
    let failed = 0;
    let unscanned = 0;
    /** 遮一段文本：命中却定位不到＝撤下；遮不掉（铸不出 token）＝计入失败。 */
    const maskText = (text) => {
        const scan = scanSensitive(text, rows, vault.knownRanges(text));
        if (scan.unlocated.length > 0) {
            // 命中了却定位不到区间（带 `*` 的通配行、整行形状）＝这段遮不住。
            // 不退回原文、也不当"没命中"放过去：整段撤下并计入失败，由调用方走拒绝那支（F07）。
            failed += 1;
            return {
                text: `[已撤下：命中「${scan.unlocated.join('、')}」但定位不到具体片段，原文不交给模型]`,
                hit: true,
            };
        }
        if (scan.ranges.length === 0)
            return { text, hit: false };
        let out = text;
        for (const range of scan.ranges) {
            // 熵段只遮不铸 token——哈希清单动辄几百段，进 vault 会把敏感卡淹掉、
            // 也让"看着像秘密的哈希"占掉回写额度。形状行（真密钥）照旧铸 token，回写不变。
            // 混合重叠段（detector 里带「＋」）不在这里拆——宁可多铸一条，也不漏回写（见交付披露）。
            if (range.detector === 'high-entropy') {
                out = `${out.slice(0, range.from)}${ENTROPY_PLACEHOLDER}${out.slice(range.to)}`;
                continue;
            }
            // 整段原文自己带 token（值身份命中整段时直接复用，不再铸第二枚）。
            if (typeof range.token === 'string') {
                tokens.push(range.token);
                out = `${out.slice(0, range.from)}${range.token}${out.slice(range.to)}`;
                continue;
            }
            // ranges 已按起点降序：从后往前换，前面的下标不会漂。
            const piece = out.slice(range.from, range.to);
            // 判过误报的段落不遮、也不铸条目：清单说「这不是秘密」，模型就该看到原文。
            // 跳过必须发生在铸 token 之前——先铸再删只会留下一枚换不回明文的死码，
            // 而模型手里仍然是占位符，等于没解决。
            if (vault.isIgnoredPlain(piece)) {
                // 留一枚码给信息栏：写「命中误报：邮箱（[[SEC-xxx]]）」，不再冒充已脱敏。
                // 码取误报清单里当初那枚（ignoredTokenOf），不是新铸——误报段的码是确定的。
                const fpToken = vault.ignoredTokenOf(piece);
                if (fpToken !== undefined)
                    falsePositives.push({ token: fpToken, label: range.label || range.detector });
                continue;
            }
            const token = vault.register(piece, {
                detector: range.detector, label: range.label, source,
            });
            if (token === undefined) {
                failed += 1;
                continue;
            }
            tokens.push(token);
            out = `${out.slice(0, range.from)}${token}${out.slice(range.to)}`;
        }
        return { text: out, hit: true };
    };
    /** * 结构化的工具产物也走同一道投影（F07）：宿主允许 `additionalContexts`、结构化 value
     * 与自定义 finalization，过去只扫 `type==='text'` 的块，等于从这些口子递进来的内容
     * 完全不过敏感判据。递归只走进字符串与容器，二进制载荷字段不扫但如实计数。
     */
    const maskAny = (value, key = '') => {
        if (typeof value === 'string') {
            if (tooBigToScan(value)) {
                // A07：32KB～2MB 仍照扫照遮（分块只用于"值不值得判"，遮罩这边按整段扫）；
                // 判据 4：超过 2MB 不再「跳扫仍交原文」——裁到上限内扫遮，尾部如实标注，
                // 超出部分的原文不外发（unscanned 只记账不够，账挡不住外发）。
                if (value.length > 2_000_000) {
                    unscanned += 1;
                    const clipped = maskText(value.slice(0, 2_000_000)).text;
                    return `${clipped}\n…[已裁：原 ${value.length} 字超出 2MB 扫描上限，超出部分未扫描、不外发]`;
                }
                return maskText(value).text;
            }
            // 判据 1：结构化键值与文本赋值同语义。值自身形状够不着（如值里不带 `password=`）
            // 时，用 `键=值` 合成文本再探一次——文本侧 `password=x` 会命中 credential-assign，
            // 结构化侧 {password:'x'} 不补这条就漏。命中 ⇒ 值换成遮后串（键名保留在结构里）。
            if (key !== '' && maskText(value).hit !== true && `${key}=${value}`.length <= 2_000_000) {
                const composed = maskText(`${key}=${value}`);
                if (composed.hit === true)
                    return composed.text;
            }
            return maskText(value).text;
        }
        if (Array.isArray(value))
            return value.map(item => maskAny(item));
        if (value !== null && typeof value === 'object')
            return Object.fromEntries(Object.entries(value).map(([childKey, child]) => [childKey, maskAny(child, childKey)]));
        return value;
    };
    const output = (Array.isArray(blocks) ? blocks : []).map((block) => {
        if (block?.type === 'text' && typeof block.text === 'string') {
            // 判据 4：text 块与结构化值同一条处置——超 2MB 裁到上限内扫遮，不整段外发原文。
            if (block.text.length > 2_000_000) {
                unscanned += 1;
                const clipped = maskText(block.text.slice(0, 2_000_000)).text;
                return { ...block, text: `${clipped}\n…[已裁：原 ${block.text.length} 字超出 2MB 扫描上限，超出部分未扫描、不外发]` };
            }
            return { ...block, text: maskText(block.text).text };
        }
        return maskAny(block);
    });
    return { blocks: output, tokens: [...new Set(tokens)], falsePositives, failed, unscanned };
}

/** 整段结果里最严的那一档动作，以及命中它的检测器名字（问一句就要用这些名字）。 */
/** * 结果里所有"能被模型读成文本"的字符串——不只 `type:'text'` 那一格（F07）。
 * 结构化 value、`additionalContexts`、自定义 finalization 递进来的嵌套内容都从同一处取，
 * 检测与遮罩因此共用一个表面：两边不会一个看得见、一个看不见（那正是刚被自己的锁抓到的错）。
 * 超长串（≥32 KB）不扫，由遮罩那一侧如实计数。
 */
function collectTexts(value, key = '', out = []) {
    if (typeof value === 'string') {
        if (value !== '')
            out.push(value);
    }
    else if (Array.isArray(value)) {
        for (const item of value)
            collectTexts(item, key, out);
    }
    else if (value !== null && typeof value === 'object') {
        for (const [childKey, child] of Object.entries(value)) {
            // 判据 1：键值合成文本也进检测集合——遮罩侧（maskAny 的 key 参数）与
            // 检测侧（这里的动作判定）才看同一批形状，不会「遮了但动作没记／记了但没遮」。
            if (typeof child === 'string' && child !== '' && childKey !== '' && !tooBigToScan(child))
                out.push(`${childKey}=${child}`);
            collectTexts(child, childKey, out);
        }
    }
    return out;
}

function scanBlocks(blocks, rows, vault) {
    const all = collectTexts(Array.isArray(blocks) ? blocks : []);
    // A07：大块不能"跳过就当干净"——跳过数要能被账上看见，哪怕整次结果只有这一块。
    const bigTexts = all.filter(text => tooBigToScan(text));
    const texts = all.filter(text => !tooBigToScan(text));
    let action = '';
    const labels = new Set();
    // A07／判据 4：大块与遮罩侧看**同一份全文**——整段扫，只有超 2MB 才裁到尾外并记 unscanned。
    // 旧形按 32000 字窗口切块，跨块形状（BEGIN 在前块尾、END 在后块头）每块都看不见
    // ⇒ 命中落空、遮罩不跑、明文出门。检测面必须用与 `maskText` 相同的范围。
    const SCAN_MAX_CHARS = 2_000_000;
    const scanBig = text => {
        const clipped = text.length > SCAN_MAX_CHARS ? text.slice(0, SCAN_MAX_CHARS) : text;
        return {
            ...scanSensitive(clipped, rows, vault?.knownRanges(clipped) ?? []),
            oversized: text.length > SCAN_MAX_CHARS,
        };
    };
    const bigScanned = bigTexts.map(scanBig);
    const unscannedBig = bigScanned.filter(scan => scan.oversized).length;
    for (const text of texts) {
        const scan = scanSensitive(text, rows, vault?.knownRanges(text) ?? []);
        if (scan.action === '')
            continue;
        for (const hit of scan.hits)
            labels.add(hit.row.label || hit.row.preset || hit.row.match);
        // 档位强弱只有一处定义：同一套词表按顺序就是强弱序，这里不另抄一张 rank 表。
        if (action === '' || RULE_ACTIONS.indexOf(scan.action) > RULE_ACTIONS.indexOf(action))
            action = scan.action;
    }
    for (const scan of bigScanned) {
        if (scan.action === '')
            continue;
        for (const hit of scan.hits)
            labels.add(hit.row.label || hit.row.preset || hit.row.match);
        if (action === '' || RULE_ACTIONS.indexOf(scan.action) > RULE_ACTIONS.indexOf(action))
            action = scan.action;
    }
    return { action, labels: [...labels].join('、'), big: unscannedBig };
}

/** * Schemastery declares but does not validate, so every value is resolved here
 * against the schema's own default and bounds — one source, no second table.
 */
function resolveConfig(raw) {
    const plain = migrateLegacyScopes(unwrapVolatile(raw) ?? {});
    const out = {};
    for (const [key, field] of Object.entries(Config.dict)) {
        const meta = field.meta ?? {};
        const value = plain[key];
        if (value === undefined) {
            out[key] = Array.isArray(meta.default) ? [...meta.default] : meta.default;
            continue;
        }
        if (field.type === 'number') {
            const numeric = Number(value);
            if (!Number.isFinite(numeric)) {
                out[key] = meta.default;
                continue;
            }
            const min = Number.isFinite(meta.min) ? meta.min : Number.MIN_SAFE_INTEGER;
            const max = Number.isFinite(meta.max) ? meta.max : Number.MAX_SAFE_INTEGER;
            out[key] = Math.min(Math.max(numeric, min), max);
            continue;
        }
        if (field.type === 'union') {
            const allowed = (field.list ?? []).map(item => item?.value);
            out[key] = allowed.includes(value) ? value : meta.default;
            continue;
        }
        if (field.type === 'array') {
            if (RULE_KEYS[key] !== undefined) {
                // Rows keep their shape; a half-typed row resolves to nothing.
                out[key] = (Array.isArray(value) ? value : [])
                    .map(item => toRule(item, RULE_KEYS[key]))
                    .filter(rule => rule !== undefined);
                continue;
            }
            out[key] = Array.isArray(value)
                ? value.filter(item => item !== undefined && item !== null).map(String)
                : [...(meta.default ?? [])];
            continue;
        }
        if (field.type === 'boolean') {
            out[key] = typeof value === 'boolean' ? value : meta.default;
            continue;
        }
        out[key] = typeof value === 'string' ? value : String(value);
    }
    return out;
}

// ──  §3.1：解释调用的推理档自保 ──────────────────────────────────────────
// `off` 只是宿主的档位 id；请求体里真正写什么，由 llm-pi-ai 用户层模型条目的
// reasoningEfforts.off 决定（catalog 把带值的 off 物化成 thinkingLevelMap.off）。
// 留空／null ⇒ 宿主连字段一起省掉 ⇒ 服务端按默认高思考档先跑思维链。
// 只补用户层缺的那一格：resolved 层写回去会把 schema 缺省钉死在用户档里；
// 用户显式写过的值一个不动。
const LLM_PI_AI_NS = 'llm-pi-ai';
const EXPLAIN_OFF_WIRE = 'none';

/** 一次写入的判定：只产 path op，不碰设置面；导出给回归锁直接验。 */
export function planExplainEffortOps(user, config = {}) {
    const providers = user !== null && typeof user === 'object' ? user.providers : undefined;
    if (providers === undefined || providers === null || typeof providers !== 'object')
        return { ops: [], filled: 0, skipped: 0 };
    // 指定预设能精确到一个模型；跟随会话时模型随会话变，配置层预知不了，
    // 只能把用户层声明过的模型逐条补齐。
    const pinned = config.reviewerSource === 'preset'
        && typeof config.reviewerProvider === 'string' && config.reviewerProvider !== ''
        && typeof config.reviewerModel === 'string' && config.reviewerModel !== '';
    const ops = [];
    let filled = 0;
    let skipped = 0;
    for (const [route, profile] of Object.entries(providers)) {
        if (profile === null || typeof profile !== 'object' || !Array.isArray(profile.models))
            continue;
        if (pinned && route !== config.reviewerProvider)
            continue;
        const models = [...profile.models];
        let changed = false;
        for (let index = 0; index < models.length; index += 1) {
            const entry = models[index];
            if (entry === null || typeof entry !== 'object')
                continue;
            if (pinned && entry.id !== config.reviewerModel)
                continue;
            const efforts = entry.reasoningEfforts;
            // 整份缺失时宿主沿用内置 catalog；补半份会被 catalog 的
            // 「至少要有一个非 off 档」校验拒掉，所以只记跳过、不写。
            if (efforts === undefined || efforts === null || typeof efforts !== 'object') {
                skipped += 1;
                continue;
            }
            if (efforts.off === EXPLAIN_OFF_WIRE)
                continue;
            if (efforts.off !== undefined && efforts.off !== null) {
                skipped += 1;
                continue;
            }
            models[index] = { ...entry, reasoningEfforts: { ...efforts, off: EXPLAIN_OFF_WIRE } };
            changed = true;
            filled += 1;
        }
        if (changed)
            ops.push({ op: 'set', path: ['providers', route, 'models'], value: models });
    }
    return { ops, filled, skipped };
}

/** 命令正文的语法事实：只报框架证得住的，不冒充「能／不能执行」的裁决。 */
function syntaxHintOf(facts) {
    const segments = Array.isArray(facts?.segments) ? facts.segments : [];
    const commandSegments = segments.filter(segment =>
        String(segment?.execFamily ?? '') === 'command' && segment?.execDynamic === true);
    if (commandSegments.length === 0)
        return '';
    if (commandSegments.some(segment => segment?.inlineCode?.chars === 0))
        return '命令正文为空，没有可执行的代码。';
    return '命令里的代码会被 shell 先处理（反引号或 $），可能不能执行；解释器收到的可能不是你写的原文。';
}

/** 三种冲突码：现代 Remote、进程内异常、只转发了文本的旧桥。 */
export function isSettingsConflict(error) {
    if (error === null || typeof error !== 'object')
        return false;
    if (error.code === 'settings/conflict' || error.code === 'SETTINGS_CONFLICT')
        return true;
    return typeof error.message === 'string'
        && (/changed since it was read/i.test(error.message) || /conflict/i.test(error.message));
}

/** 一趟自保：读用户层 → 算 op → mutate。冲突时放弃注入，不改内存态、不重试。 */
export async function runExplainEffortGuard(settings, config = {}) {
    if (config.explainNoThinking === false)
        return { status: 'off' };
    if (typeof settings?.mutate !== 'function' || typeof settings?.describe !== 'function')
        return { status: 'unavailable' };
    let user;
    try {
        const rows = settings.describe();
        user = Array.isArray(rows) ? rows.find(row => row?.ns === LLM_PI_AI_NS)?.user : undefined;
    }
    catch {
        return { status: 'unavailable' };
    }
    if (user === undefined || user === null || typeof user !== 'object')
        return { status: 'unavailable' };
    const plan = planExplainEffortOps(user, config);
    if (plan.ops.length === 0)
        return { status: plan.skipped > 0 ? 'conflict' : 'ready', ...plan };
    try {
        await settings.mutate(LLM_PI_AI_NS, plan.ops);
        return { status: 'ready', ...plan };
    }
    catch (error) {
        return {
            status: isSettingsConflict(error) ? 'conflict' : 'unavailable',
            ...plan,
            error: String(error?.message ?? error),
        };
    }
}

/**
 * 调度：namespace 注册稍晚，启动后 500ms 先排一趟，配置变更再排。
 * 读到已写好的用户层后 ops 为空，自然停下，不会被自己的写拖成死循环。
 * 事件里的写必须跑在 apply 时创建的 AsyncResource 里：0.1.7 的
 * document-updated 在宿主自己的写事务内抛出，事务里再写会被拒。
 * 只有明确冲突／关掉开关才禁止解释调用选 off 档；宿主不可用时仍允许选，
 * 这样客户端自己配好 off 的老环境不会反而变慢。
 */
function installExplainEffortGuard(settings, getConfig) {
    const scope = new AsyncResource('dsh-auto-approval-frame:explain-effort');
    let blocked = false;
    const rerun = async () => {
        const outcome = await runExplainEffortGuard(settings, getConfig());
        blocked = outcome.status === 'off' || outcome.status === 'conflict';
        return outcome;
    };
    const timer = setTimeout(() => { void rerun().catch(() => {}); }, 500);
    if (typeof timer?.unref === 'function')
        timer.unref();
    return {
        rerun: () => scope.runInAsyncScope(() => rerun()),
        allowEffort: () => blocked === false && getConfig()?.explainNoThinking !== false,
    };
}

export function apply(ctx, rawConfig, overrides = {}) {
    // The two host effects (a model call, a filesystem read) are the only
    // seams; a test may replace them, the runtime never passes them.
    // ──  §4：任务卡按会话存；进程内即可，重启丢卡就从原话重抽 ──
    const CARD_STORE = apply.CARD_STORE ?? new Map();
    apply.CARD_STORE = CARD_STORE;
    const userWordsOf = (session) => {
        try {
            const events = session?.snapshotEvents?.() ?? [];
            return events
                .filter(event => String(event?.type ?? '') === 'user/message')
                .map(event => (event?.data?.content ?? [])
                    .filter(part => part?.type === 'text')
                    .map(part => String(part.text ?? ''))
                    .join(' '))
                .filter(text => text.trim() !== '')
                .join('\n');
        }
        catch {
            return '';
        }
    };
    // 会话早期的几句原话：长会话里被最近窗口挤掉的任务句要留在证据里，但不再单独盖「长期任务」章。
    // 它们带原始事件下标交出去，和最近几句合成一条按时间排的轴——早期句与最近句谁先谁后由 seq 定，
    // 不再靠「盖章块在前、最近块在中、更早块在后」这种位置暗示。
    // 取样仍沿用旧口径：最早一句＋带盘符路径的话——「看看 F:\…」这类作业面常在中段，只取开头会漏；
    // 每段各自截断，免得开头太长把中段点明的作业面裁掉；也不把所有旧路径都带上，免得捞回早先撤销的范围。
    // 这些句子只进送审文本，不进授权三格的计算——授权判定仍只看 userIntents 的最近句，判据不动。
    const earlyIntentsOf = (session, keepRecent = 8) => {
        try {
            const events = session?.snapshotEvents?.() ?? [];
            const all = [];
            for (let index = 0; index < events.length; index += 1) {
                const event = events[index];
                if (String(event?.type ?? '') !== 'user/message' || event?.data?.source?.kind !== 'user')
                    continue;
                const text = (event?.data?.content ?? [])
                    .filter(part => part?.type === 'text')
                    .map(part => String(part.text ?? ''))
                    .join(' ')
                    .trim();
                if (text !== '')
                    all.push({ seq: index, text });
            }
            if (all.length <= keepRecent)
                return [];
            const picked = [];
            const add = (entry) => {
                if (picked.length >= 4)
                    return;
                const body = String(entry?.text ?? '').slice(0, 600);
                if (body !== '' && picked.some(item => item.text === body) === false)
                    picked.push({ seq: entry.seq, origin: 'user-message', text: body });
            };
            add(all[0]);
            const drive = /[A-Za-z]:[\\/]/;
            for (const entry of all) {
                if (picked.length >= 4)
                    break;
                if (drive.test(entry.text) === true)
                    add(entry);
            }
            add(all[1]);
            return picked;
        }
        catch {
            return [];
        }
    };
    // 本机提问卡的点选：从会话事件里把 ask_user_question 的问句、选项和用户选中项对上。
    // 只认这个工具自己的 tool/call＋tool/result 配对；别的工具回传的 answers 一个字不取。
    const questionAnswersOf = (session) => {
        try {
            const events = session?.snapshotEvents?.() ?? [];
            const calls = new Map();
            for (const event of events) {
                if (String(event?.type ?? '') !== 'tool/call')
                    continue;
                if (String(event?.data?.name ?? '') !== 'ask_user_question')
                    continue;
                const callId = String(event?.data?.callId ?? '');
                if (callId === '')
                    continue;
                let args;
                try {
                    args = JSON.parse(String(event?.data?.arguments ?? ''));
                }
                catch {
                    continue;
                }
                const questions = Array.isArray(args?.questions) ? args.questions : [];
                if (questions.length > 0)
                    calls.set(callId, questions);
            }
            const out = [];
            for (const event of events) {
                if (String(event?.type ?? '') !== 'tool/result')
                    continue;
                const data = event?.data ?? {};
                const callId = String(data?.message?.toolCallId ?? data?.toolCallId ?? '');
                const questions = calls.get(callId);
                if (questions === undefined)
                    continue;
                const text = (Array.isArray(data?.message?.content) ? data.message.content : [])
                    .filter(part => part?.type === 'text')
                    .map(part => String(part.text ?? ''))
                    .join('\n');
                let parsed;
                try {
                    parsed = JSON.parse(text);
                }
                catch {
                    continue;
                }
                for (const answer of Array.isArray(parsed?.answers) ? parsed.answers : []) {
                    const selected = Array.isArray(answer?.selected) ? answer.selected.map(String) : [];
                    if (selected.length === 0)
                        continue;
                    const question = questions.find(item => String(item?.id ?? '') === String(answer?.id ?? ''));
                    const stamp = Number(event?.time ?? 0);
                    for (const label of selected) {
                        const option = (Array.isArray(question?.options) ? question.options : [])
                            .find(item => String(item?.label ?? '') === label);
                        out.push({
                            at: Number.isFinite(stamp) && stamp > 0 ? new Date(stamp).toISOString().slice(11, 16) : '',
                            question: String(question?.question ?? ''),
                            answer: label,
                            description: String(option?.description ?? ''),
                            toolCallId: callId,
                        });
                    }
                }
            }
            return out.slice(-6);
        }
        catch {
            return [];
        }
    };
    const fingerprintOf = text => createHash('sha256').update(String(text ?? '')).digest('hex').slice(0, 16);

    const runReview = overrides.review ?? reviewAction;
    const anyCtx = ctx;
    const approval = anyCtx.get('approval');
    const permissionPresets = anyCtx.get('permissionPresets');
    const llm = anyCtx.get('llm');
    const settings = anyCtx.get('settings');
    const parentAgent = (sessionId) => anyCtx.get('agents')?.get(sessionId);
    if (approval?.config?.policy === 'never') {
        // Host premise made loud: with the approval service pinned to `never`
        // no ask is emitted, so the frame gates nothing and says nothing.
        console.warn('[dsh-auto-approval-frame] host approval policy is never; the frame stays inactive until it is ask');
    }
    const stateDir = join(DSH_HOME_PATH(), 'auto-approval-frame');
    const auditDir = join(stateDir, 'audit');
    const pending = createPendingStore();
    // 人刚放行过的同类动作记成回执（同会话、30 分钟、配置版本一变全失效），
    // 第二回合不再问。内存态：不落盘，重启即忘。
    const receipts = createReceiptStore();
    // 理解层（第六条下半段）：原话里「200」这类抽不出的写法，交给模型提名。
    // 只在**用户消息**到达时跑，结果按会话缓存、带诞生序号；不落盘、不跨会话、
    // 不参与任何判定——它只把卡片上那句话写清楚（「你说的 200 就是这台？」）。
    const UNDERSTOOD = new Map();
    // 见过的远端主机：只用来统计「哪些段是本项目的网段」，不上报、不落盘。
    const SEEN_HOSTS = [];
    const noteSeenHosts = (facts) => {
        for (const host of facts?.remoteHosts ?? []) {
            const text = String(host ?? '').trim();
            if (text !== '')
                SEEN_HOSTS.push(text);
        }
        if (SEEN_HOSTS.length > 512)
            SEEN_HOSTS.splice(0, SEEN_HOSTS.length - 512);
    };
    const understandOf = (sessionId) => {
        const key = sessionId === null || sessionId === undefined ? null : String(sessionId);
        return key === null ? [] : (UNDERSTOOD.get(key)?.proposals ?? []);
    };
    const understandMessage = (session, event) => {
        const sessionId = session?.id;
        if (sessionId === undefined || sessionId === null)
            return;
        const seq = Number(event?.seq ?? -1);
        const prev = UNDERSTOOD.get(String(sessionId));
        if (prev !== undefined && prev.seq >= seq)
            return;
        const sentences = (event?.data?.content ?? [])
            .filter(part => part?.type === 'text')
            .map(part => String(part.text ?? ''))
            .filter(text => shouldUnderstand(text));
        if (sentences.length === 0)
            return;
        const hosts = [...new Set(SEEN_HOSTS)].slice(-24);
        const nets = netsFromHosts(SEEN_HOSTS);
        understandTask({ llm, session, config, sentences, nets, hosts })
            .then((result) => {
                if (result?.status !== 'ready' || (result.proposals ?? []).length === 0)
                    return;
                // 只留最后一条：理解结果永远跟着最近一句原话，旧的不覆盖新的。
                UNDERSTOOD.set(String(sessionId), { seq, proposals: result.proposals });
                if (UNDERSTOOD.size > 256)
                    UNDERSTOOD.delete(UNDERSTOOD.keys().next().value);
            })
            .catch(() => {
                // 理解失败＝没有候选：卡片照旧只问落点，绝不影响判定与放行。
            });
    };
    // callId → the frame's own decision, so the final tool result can be tied
    // back to the row that allowed/asked it. Bounded: a call that never
    // produces a result must not grow the map forever.
    const decidedByCall = new Map();
    // 脚本 provenance（C4）：写入落地后记 path＋sha256＋来源；执行脚本时按同 path 同 hash 查。
    const provenanceStore = createProvenanceStore({ dir: stateDir });
    const writeTargetsByCall = new Map();
    const scriptByCall = new Map();
    // 同一 callId 的「规则行该写成什么」：命令表是按段前缀逐词比的，所以不能拿整条命令串去存
    // （`cd x && VAR=1 ./build.bat test` 那串比不中任何一段）。值由承载脚本的那一段算出来：
    // 脚本自己就是命令 ⇒ `build.bat`；解释器带脚本参数 ⇒ `python tools/deploy.py`。
    const scriptMatchByCall = new Map();
    // 宿主人工答复（allowed-once／allowed-always）按 callId 记一笔：floor／规则 ask 没有
    // decidedByCall 时，post-execute 仍能知道这次落地是人批的。
    const humanAllowedCalls = new Map();
    // callId → 会话（最近 200 个）。审批卡上的「AI 解读」是浏览器打 HTTP 路由过来的，
    // 那条路上没有执行端的会话，而 `reviewerSource=session` 要从会话头取 provider/model。
    // 判定时手里正好有会话，就按 callId 记一笔，解读直接复用同一条模型路由。
    const sessionByCall = new Map();
    const rememberSession = (callId, session) => {
        if (callId === null || callId === undefined || session === undefined || session === null)
            return;
        const key = String(callId);
        sessionByCall.delete(key);
        sessionByCall.set(key, session);
        while (sessionByCall.size > 200)
            sessionByCall.delete(sessionByCall.keys().next().value);
    };
    // callId → 执行者子会话自己的 ID 与显示名（仅子代理执行时写）。与 sessionByCall 分开：
    // 后者存 authority 会话（子代理时是父会话，供 AI 解读取模型路由），语义不同，不能混用。
    // 供 trace() 统一补台账字段，避免在每个落账点散落补字段。同样 200 上限。
    const originByCall = new Map();
    const rememberOrigin = (callId, session, agent) => {
        if (callId === null || callId === undefined || session?.header?.origin !== 'subagent' || session.id == null)
            return;
        // 子代理 name 只作下拉的显示名；取不到就空着，界面回落显示 ID，绝不编一个名字。
        const name = [agent?.name, session?.header?.name, session?.name]
            .find(value => typeof value === 'string' && value.trim() !== '');
        const key = String(callId);
        originByCall.delete(key);
        originByCall.set(key, { id: String(session.id), name: typeof name === 'string' ? name.trim() : '' });
        while (originByCall.size > 200)
            originByCall.delete(originByCall.keys().next().value);
    };
    // callId → 这张卡的详情分区（最近 200 张）。宿主只渲染 displayReason 一行且不认换行，
    // 「命中／目标／评审原话／评审看到」挤在那行里读不成句。卡头只留性质与
    // 原因，余下的按 callId 存这里，详情区自己取——同一份读数，不在两处各拼一遍。
    const cardDetailByCall = new Map();
    const rememberCardDetail = (callId, detail) => {
        if (callId === null || callId === undefined || callId === '')
            return;
        const key = String(callId);
        cardDetailByCall.delete(key);
        cardDetailByCall.set(key, detail);
        while (cardDetailByCall.size > 200)
            cardDetailByCall.delete(cardDetailByCall.keys().next().value);
    };
    // 判据 3：发布授权一次性。`consumedPublish`＝已经成功用过的「会话｜远端｜分支」，
    // `pendingPublish`＝本次调用被授权覆盖、但还没确认落地的目标（要等执行成功才记账）。
    const consumedPublish = new Set();
    const pendingPublish = new Map();
    // 本进程里**真铸出过占位符**的会话（最近 512 个）。回写支路照旧对这些会话记账；
    // 没铸过的会话只回填、不记账——用户看到的那条「占位符没回写：neteco_app.exe（超过 4 MB）」
    // 就是这样冒出来的：当天在别的调用里脱敏过一次，之后每一次 `cp` 一个编译产物都来过一遍文件。
    // 回填本身不因此关闭（重启后会话换了、上下文里仍可能有旧占位符，回填要照做）。
    const vaultedSessions = new Map();
    const markVaulted = (sessionId) => {
        if (typeof sessionId !== 'string' || sessionId === '')
            return;
        vaultedSessions.delete(sessionId);
        vaultedSessions.set(sessionId, true);
        if (vaultedSessions.size > 512)
            vaultedSessions.delete(vaultedSessions.keys().next().value);
    };
    const consumedFor = (sessionId) => {
        const prefix = `${sessionId ?? ''}|`;
        return [...consumedPublish]
            .filter(key => key.startsWith(prefix))
            .map(key => {
                const [remote, branch] = key.slice(prefix.length).split('|');
                return { remote: remote ?? '', branch: branch ?? '' };
            });
    };
    let lastGoodConfig = null;
    // B12 判据 3：「配置损坏」是显式状态，不许藏在静默默认档里。损坏来源两种：
    // 解析抛异常（unparsable）与成功解析但带无效规则行（rules-invalid）。损坏时
    // safeResolve 保 last-good、不采用坏配置；这一格在页面（FRAME 路由）与台账各留一份。
    // （这三格必须声明在 safeResolve 首次调用之前——首调就在下一行。）
    let configDamage = null;
    // B12 判据 2：同一份损坏只落一次台账——损坏载荷不变就不重复刷。
    let damageLedgerKey = '';
    // B12 判据 4：迁移告知的生效版本。forward（存下的版本纪元更新）时生效版本用
    // acceptConfigVersion 返回值＝保持本机版本，不清空用户规则；正常时＝存下的版本串。
    let effectiveVersion = '';
    let config = safeResolve(rawConfig);
    // 解释调用自己定 off 档，wire 值由客户端用户层说了算；这一层负责把缺的
    // 那一格补上，冲突就放弃（不改用户已有值、不让解释调用趁机硬选档）。
    const explainEffort = installExplainEffortGuard(settings, () => config);
    let booted = false;
    // 链校验结论按进程内缓存，5 秒内复用；任何台账户写入／清空／裁剪当场失效。
    // verify 本身要重读全部段并逐段 sha256（实测 613ms），不能挂在每次列表请求上。
    let chainCache = null;
    const auditChain = () => {
        const now = Date.now();
        if (chainCache !== null && now - chainCache.at < 5000)
            return chainCache.chain;
        const chain = store.verify();
        chainCache = { at: now, chain };
        return chain;
    };
    const openStore = () => {
        const next = createAuditStore({
            dir: auditDir,
            maxSegmentBytes: config.maxSegmentBytes,
            retentionDays: config.retentionDays,
            maxTotalBytes: config.maxTotalBytes,
        });
        for (const method of ['append', 'clear', 'prune', 'migrateLegacy']) {
            const original = next[method].bind(next);
            next[method] = (...args) => {
                const result = original(...args);
                chainCache = null;
                return result;
            };
        }
        return next;
    };
    let store = openStore();
    // 审计索引预热：下一个事件循环就开跑（不是 500ms——用户点得比那快，就会自己撞上整本重建）。
    //  routes 与预热共用同一个 promise：预热在飞时路由等它，不各建一遍索引。
    let auditWarm = null;
    const warmAudit = () => {
        if (auditWarm === null)
            auditWarm = Promise.resolve().then(() => {
                // 带计数查一次：才会走 indexReady ⇒ 复用落盘索引并补尾（或首启建一次库）。
                // 只查列表不带计数时 ready=false，索引根本不会被触发，预热等于白跑。
                store.query({ limit: 1 });
                auditChain();
            });
        return auditWarm;
    };
    const warmTimer = setTimeout(() => { void warmAudit().catch(() => {}); }, 0);
    if (typeof warmTimer?.unref === 'function')
        warmTimer.unref();
    anyCtx.effect(() => () => clearTimeout(warmTimer), 'dsh-auto-approval-frame: 审计索引预热卸载腿');
    // 明文↔token 的映射表：与台账同一目录、绝不进台账。
    const vault = createSecretVault({ dir: stateDir });
    // 存量旧币带键名（token 按「键名＋值」哈希，同值换键名就劈成两枚）：随插件启动迁移一次，
    // 覆盖所有用户，不靠本机一次性脚本。幂等；只回计数不回明文；旧 token 作废要重发文本。
    const vaultMigration = vault.migrateCredentialKey();
    if (vaultMigration.ok === true && vaultMigration.changed > 0)
        store.append({
            category: 'lifecycle',
            eventType: 'vault.migrate',
            decision: 'info',
            layer: 'lifecycle',
            changed: vaultMigration.changed,
            added: vaultMigration.added,
            removed: vaultMigration.removed,
            message: `凭据赋值旧币迁移：剥键名 ${vaultMigration.changed} 条（新铸 ${vaultMigration.added}／复用 ${vaultMigration.changed - vaultMigration.added}），旧码保留可用`,
        });
    // 台账落盘前的投影：与结果侧 maskText 同一把尺——命中敏感即铸 [[SEC-xxx]]，
    // 明文只进密库、码进台账，人能凭码手工修正误报。此前台账只做形状遮挡
    // （`[已遮罩:email]`），遮完即丢、不可回查，也没法在敏感信息表里认出来标误报。
    // 顺序：① maskKnown 把已登记的明文换回旧码（幂等，见下）→ ② scanSensitive 找新命中
    // → ③ vault.register 铸码替换 → ④ redactSecrets 兜底形状／秘密值。
    // 为什么这把尺不会把台账撑大：tokenFor 是确定性 HMAC，同明文同码；register 对同码
    // 只加 hits、不新增条目（vault.js register），所以相同命中重复落账也只有一枚。
    // 误报（isIgnoredPlain）按结果侧语义跳过——清单说「不是秘密」就留原文，不铸也不遮。
    const ledgerTokenize = (text) => {
        let out = vault.maskKnown(text);
        const scan = scanSensitive(out, sensitiveRows(config), vault.knownRanges(out));
        // 命中却定位不到（通配／整行形状）在结果侧是 fail-closed 撤下；台账没有「撤下」
        // 这个处置，交给 redactSecrets 兜底遮挡即可，不把整段证据从账上抹掉。
        for (const range of scan.ranges) {
            // 高熵段只遮不铸（同结果侧：哈希清单不进 vault，免得淹没敏感卡）。
            if (range.detector === 'high-entropy')
                continue;
            // 整段已带 token 的复用原码，不铸第二枚。
            if (typeof range.token === 'string')
                continue;
            const piece = out.slice(range.from, range.to);
            if (vault.isIgnoredPlain(piece))
                continue;
            // 铸不出码（表写不下去）：留原文给 redactSecrets 兜底遮挡，不把整段当没命中。
            const token = vault.register(piece, { detector: range.detector, label: range.label, source: 'ledger' });
            if (token === undefined)
                continue;
            out = `${out.slice(0, range.from)}${token}${out.slice(range.to)}`;
        }
        return out;
    };
    const ledgerSafe = (value, secretValues = []) => redactSecrets(ledgerTokenize(String(value ?? '')), secretValues);
    // 那张三选一卡片走宿主自己的问答通道（不是自研面板）；没有它≠没有敏感保护，
    // 只是「询问」那一档退回本行的默认处置。
    const userQuestions = anyCtx.get('userQuestions');

    // A13：解析失败不许整份回 schema 默认值——那会把用户写好的 deny 行悄悄丢掉。
    // 留一份"上一次成功解析的完整配置"，坏输入一律退回它；首启没有上一份才用默认值。
    // B12 判据 3：**成功解析但内容失效**也按异常同级处理——任一规则行带 `invalid`
    // 标记（坏正则／档位不在册…）就判整份配置损坏：保 last-good、不采用、显式留格。
    function damagedRulesOf(resolved) {
        const out = [];
        for (const [key, plane] of Object.entries(RULE_KEYS)) {
            const rows = Array.isArray(resolved[key]) ? resolved[key] : [];
            rows.forEach((row, index) => {
                if (row?.invalid)
                    out.push({ key, plane, index, preset: row.preset ?? '',
                        // 敏感面的条件值是秘密：损坏报告只指到行号与原因，不回显条件。
                        match: plane === 'sensitive' ? '' : String(row.match ?? ''), reason: row.invalid });
            });
        }
        return out;
    }

    function safeResolve(value) {
        try {
            const next = resolveConfig(value);
            const damaged = damagedRulesOf(next);
            if (damaged.length > 0) {
                configDamage = { reason: 'rules-invalid', damaged, at: new Date().toISOString() };
                console.error(`[dsh-auto-approval-frame] config damaged (${damaged.length} invalid rule row(s)); keeping the previous good one`);
                return lastGoodConfig ?? resolveConfig({});
            }
            configDamage = null;
            lastGoodConfig = next;
            return next;
        }
        catch (error) {
            configDamage = { reason: 'unparsable', error: String(error?.message ?? error), at: new Date().toISOString() };
            console.error('[dsh-auto-approval-frame] invalid config; keeping the previous good one', error);
            return lastGoodConfig ?? resolveConfig({});
        }
    }

    // B12 判据 3：损坏格落台账——载荷不变只落一次；恢复合法后清空计数器（不落"恢复"件，
    // 恢复本身由 config.changed 件与 FRAME 路由的 configDamage:null 呈现）。
    function announceConfigDamage(source) {
        if (configDamage === null) {
            damageLedgerKey = '';
            return;
        }
        const key = JSON.stringify(configDamage);
        if (key === damageLedgerKey || booted === false || !store?.append)
            return;
        damageLedgerKey = key;
        const detail = configDamage.damaged ? `${configDamage.damaged.length} 条规则无效`
            : configDamage.violations ? `${configDamage.violations.length} 行保存被拒`
                : (configDamage.error ?? '解析失败');
        store.append({
            category: 'config',
            eventType: 'config.damaged',
            decision: 'info',
            layer: 'config',
            source,
            damage: configDamage,
            message: `配置损坏：保持上一次合法配置生效，坏配置未采用（${detail}）`,
        });
    }

    // B12 判据 4：告知「只一次」的依据落台账——同一对（存下版本 → 现版本）的告知件
    // 已经落过账就不再向页面递（重启不刷屏）；版本对变了才再告知。台账读不动时宁可
    // 多告一次也不静默吞掉。
    let migrationNoticeVisible = null;
    function announceMigration(notice, storedVersion, currentVersion) {
        const dedupKey = `migration ${storedVersion} => ${currentVersion}`;
        try {
            const seen = store.query({ category: 'config', q: dedupKey, limit: 1 });
            const fresh = (seen?.matched ?? 0) === 0;
            if (fresh)
                store.append({
                    category: 'config',
                    eventType: 'config.migration',
                    decision: 'info',
                    layer: 'config',
                    source: 'settings/document-updated',
                    storedVersion,
                    currentVersion,
                    level: notice.level,
                    effectiveVersion,
                    message: `${dedupKey} ${notice.text}`,
                });
            migrationNoticeVisible = fresh
                ? { level: notice.level, text: notice.text, storedVersion, currentVersion, effectiveVersion }
                : null;
        }
        catch {
            migrationNoticeVisible = { level: notice.level, text: notice.text, storedVersion, currentVersion, effectiveVersion };
        }
    }

    let sealingSensitive = false;
    // 自己刚写进去的那一组密文（按 match 串比）：宿主回推 document-updated 时据此认出
    // 「这是插件的改封，不是用户改了配置」，不往变更台账里写一条假的用户变更。
    let sealedPatchMatches = null;
    /** * 把宿主设置面里残留的明文敏感条件改写成密文（迁移／自愈）。
     * 写不进去只报一行：内存态不动，页面下次保存时还会再封一次。
     */
    async function sealStoredSensitiveRules() {
        if (sealingSensitive === true || typeof settings?.update !== 'function')
            return;
        sealingSensitive = true;
        try {
            const row = settings?.describe?.().find?.(entry => entry.ns === SETTINGS_NS);
            const rows = row?.value?.sensitiveRules;
            if (!Array.isArray(rows))
                return;
            const sealed = sealSensitiveRows(rows);
            if (JSON.stringify(sealed) === JSON.stringify(rows))
                return;
            sealedPatchMatches = sealed.map(item => String(item?.match ?? ''));
            await settings.update(SETTINGS_NS, { sensitiveRules: sealed });
        }
        catch (error) {
            console.error('[dsh-auto-approval-frame] sensitive rules could not be sealed at rest', error);
        }
        finally {
            sealingSensitive = false;
        }
    }

    /** 把自愈结果（过期预设清理）写回宿主盘面。冲突／失败只报一行：内存已用清理后的，
     *  宿主回推时再算一遍同样会清，不重试、不覆盖并发改动。与敏感面密封共用自己的回推识别。 */
    async function pruneStoredRows(patch) {
        try {
            await settings.update(SETTINGS_NS, patch);
        }
        catch (error) {
            console.error('[dsh-auto-approval-frame] stale preset prune could not be persisted', error);
        }
    }

    function applyStoredRow() {
        try {
            const row = settings?.describe?.().find?.(entry => entry.ns === SETTINGS_NS);
            const merged = { ...rawConfig, ...(row?.value ?? {}) };
            // 过期预设真清：插件升级删掉出厂行后，用户配置里物化的旧预设行仍在盘上。
            // 生效表（effectiveRows）是唯一口径——它不认的 preset 就是过期。清完内存态
            // 与宿主盘面一起改，不再靠用户去设置页点保存。判据与写回都放在加载这一趟，
            // 写回失败只报一行、内存照常用清理后的，下次加载再试。
            let staleWriteback = null;
            try {
                const roots = resolveRoots(process.cwd(), config);
                const pruned = pruneStalePresetRows(merged, roots);
                if (pruned.dropped.length > 0) {
                    Object.assign(merged, pruned.config);
                    staleWriteback = {};
                    for (const item of pruned.dropped) {
                        const rows = pruned.config[item.key];
                        // 敏感面盘上是密文：自愈写回不许把明文落盘。
                        staleWriteback[item.key] = item.key === 'sensitiveRules' ? sealSensitiveRows(rows) : rows;
                    }
                }
            }
            catch (error) {
                console.error('[dsh-auto-approval-frame] stale preset prune failed, keeping stored rows', error);
            }
            // 敏感面的条件值在盘上是密文：验证与生效表都必须在明文上做，
            // 否则一条坏正则只要先被封起来就能绕过保存闸。
            const openedSensitive = openSensitiveRows(merged.sensitiveRules);
            if (openedSensitive.sealedCount > 0 || openedSensitive.needsSeal === true)
                merged.sensitiveRules = openedSensitive.rows;
            // 宿主回推的是不是我们自己刚写的那组密文：是 ⇒ 这次不算用户改配置。
            const storedMatches = Array.isArray(row?.value?.sensitiveRules)
                ? row.value.sensitiveRules.map(item => String(item?.match ?? ''))
                : [];
            const ownSeal = sealedPatchMatches !== null
                && JSON.stringify(storedMatches) === JSON.stringify(sealedPatchMatches);
            if (sealedPatchMatches !== null && ownSeal !== true && sealingSensitive !== true)
                sealedPatchMatches = null;
            // B12 判据 2：保存侧逐行闸。宿主设置面推进来的规则表先逐行验形：坏正则／
            // 档位不在册／缺 match 的显式空列在这一步**整单拒绝**——保留当前生效配置，
            // 错误指到具体表、具体行号与原因，不许再退化成「行进表但 enabled:false」的静默失效。
            const violations = [];
            for (const [key, plane] of Object.entries(RULE_KEYS)) {
                const check = validateRuleRows(merged[key], plane);
                if (!check.ok)
                    violations.push(...check.errors.map(error => ({ key, ...error })));
            }
            if (violations.length > 0) {
                configDamage = { reason: 'save-rejected', violations, at: new Date().toISOString() };
                console.error(`[dsh-auto-approval-frame] config save rejected (${violations.length} invalid row(s)); keeping the live config`);
                announceConfigDamage('settings/save-gate');
                return false;
            }
            const next = safeResolve(merged);
            const changed = EDITABLE_KEYS.filter(key => JSON.stringify(next[key]) !== JSON.stringify(config[key]));
            const prior = config;
            const priorVersion = configVersionOf(config);
            config = next;
            // B12 判据 4：迁移告知接线（23 留的口子）。存下的 configVersion（页面保存
            // 配置时一起写的）与现配置版本交给纯函数；forward 时生效版本用
            // acceptConfigVersion 的返回值（保持本机版本），用户规则一行不清空。
            const storedVersion = String(row?.value?.configVersion ?? '');
            const currentVersion = configVersionOf(next);
            const notice = migrationNoticeOf(storedVersion, currentVersion, next);
            effectiveVersion = acceptConfigVersion(priorVersion, storedVersion).version;
            migrationNoticeVisible = null;
            if (notice.level !== 'none' && notice.text !== '')
                announceMigration(notice, storedVersion, currentVersion);
            announceConfigDamage('settings/document-updated');
            if (changed.some(key => key === 'retentionDays' || key === 'maxTotalBytes' || key === 'maxSegmentBytes'))
                store = openStore();
            if (booted && changed.length > 0 && ownSeal !== true)
                store.append({
                    category: 'config',
                    eventType: 'config.changed',
                    decision: 'info',
                    layer: 'config',
                    keys: changed,
                    // 变更通道只有宿主设置面（本包不自带改配置的路由），所以来源写得死；
                    // 真正缺的是"改了什么"——没有它，事后无法回答哪条 deny 被删。
                    source: 'settings/document-updated',
                    diff: configDiff(prior, next, changed),
                    message: `配置变更：${changed.join('、')}`,
                });
            // 自愈写回宿主：过期预设这一轮被清掉了，盘面也要跟着改——这不是用户在设置页
            // 点保存，所以按 ownSeal 同一路标记，别往变更台账里写一条假的用户变更。
            if (staleWriteback !== null && typeof settings?.update === 'function') {
                sealedPatchMatches = Array.isArray(staleWriteback.sensitiveRules)
                    ? staleWriteback.sensitiveRules.map(item => String(item?.match ?? '')) : null;
                void pruneStoredRows(staleWriteback);
            }
            if (ownSeal === true)
                sealedPatchMatches = null;
            // 盘上仍是明文的用户条件：这一轮封回去（迁移／自愈）。异步写，不挡本次生效。
            if (openedSensitive.needsSeal === true)
                void sealStoredSensitiveRules();
            return true;
        }
        catch (error) {
            console.error('[dsh-auto-approval-frame] stored config invalid, keeping live config', error);
            return false;
        }
    }
    applyStoredRow();

    const migration = store.migrateLegacy(join(stateDir, 'decisions.jsonl'));
    if (migration.ok === false)
        console.warn(`[dsh-auto-approval-frame] legacy audit migration failed: ${migration.reason}`);

    const gatedMissing = () => missingGatedPresets(permissionPresets, config.gatedPresets);
    const missingGated = gatedMissing();
    if (missingGated.length > 0)
        console.warn(`[dsh-auto-approval-frame] managed permission preset(s) missing: ${missingGated.join(', ')}; the frame will not manage any session until they exist`);
    // 预设读取面＝宿主的公开 `current(session)`。这一面缺失时本插件判不出「这条会话
    // 在哪个权限档」，受管档门与子代理权威链都失去依据，一律交回人工；缺失必须可见，
    // 所以它同时进启动台账与设置页横幅（`presetSurfaceMissing`），不静默降级。
    const presetSurfaceGone = presetSurfaceMissing(permissionPresets);
    if (presetSurfaceGone)
        console.warn('[dsh-auto-approval-frame] the host exposes no public preset surface; the frame hands every call back to manual approval');
    const boot = store.append({
        category: 'lifecycle',
        eventType: 'lifecycle.boot',
        decision: 'info',
        layer: 'lifecycle',
        mode: config.mode,
        reviewer: config.reviewerSource,
        gatedPresets: config.gatedPresets,
        missingGatedPresets: missingGated,
        presetSurfaceMissing: presetSurfaceGone,
        stateDir,
        message: presetSurfaceGone
            ? '宿主没有公开的预设读取面：本插件判不出会话在哪个权限档，全部调用交回人工'
            : missingGated.length > 0
                ? `受管权限档不在宿主权限表：${missingGated.join(', ')}；在这些档出现前，本插件不接管任何会话`
                : `仅接管这些权限档的会话：${config.gatedPresets.join(', ')}；其余档的调用只记录、不判定`,
    });
    booted = true;
    // B12 判据 3：启动时就带损坏（首启 rawConfig 无效／带 invalid 行）→ 台账留格。
    // applyStoredRow 在 booted 之前跑，损坏件由这里补落一次（载荷不变只此一件）。
    announceConfigDamage('lifecycle.boot');
    if (boot.ok === false)
        console.warn(`[dsh-auto-approval-frame] audit store is unwritable (${boot.reason}); 拦仍生效，要放行／要问人的一律交回人工，不付模型钱，也不记自己配不成对的 ask`);

    // The settings page runs in the webview, which has no filesystem access. The
    // host reads the audit store and answers the page's same-origin requests; no
    // copy is written anywhere. Registered on the carrier's Fetch registry, the
    // same plane the built-in plugins use, so the carrier's own auth fence runs
    // before these handlers.
    /** * Dry-run the chain on one command line. The model is never called: this
     * answers "which step decides this, and why", not "would the AI agree".
     * A bare path is tried as a deletion — the harshest action it could take.
     */
    function explain(input) {
        const asPath = /^(?:[A-Za-z]:[\/]|\\|\/|~[\/])/.test(input) && !/\s/.test(input);
        // 与 tools/pre-execute 同一条链：walkLadder → ladderSteps → ladderVerdict。
        // 模拟审批不再自己走一遍事实／下界／规则，所以它不可能和真判定说两套。
        const cwd = process.cwd();
        const walk = walkLadder({
            toolName: 'bash',
            args: { command: asPath ? `rm -f "${input}"` : input },
            config,
            roots: resolveRoots(cwd, config),
        });
        const steps = ladderSteps(walk, { enabled: config.enabled, gatedPresets: config.gatedPresets });
        const { counts, total } = ladderRuleCounts(config);
        return {
            input,
            command: walk.command,
            asPath,
            verdict: ladderVerdict(walk, { enabled: config.enabled }),
            steps,
            rules: counts,
            ruleTotal: total,
            // 真判定按各自会话的 cwd 解析路径，模拟只能按插件所在目录；
            // 不说清这一条，跨目录的会话就会觉得「模拟和实际不一样」。
            cwd,
            caveat: `按目录 ${cwd} 判定；若该会话的工作目录不同，路径相关的落点可能不一样。`
        };
    }

    const bindAuditRoutes = (routeCtx, connection) => {
        const register = (path, methods, fetch, label) => routeCtx.effect(
            () => connection.fetch.register({ path, methods, requestBody: 'buffered', fetch }),
            label,
        );
        register(AUDIT_ROUTE, ['GET'], async (request) => {
            if (!isTrustedLedgerRequest(request))
                return jsonResponse(403, { ok: false, error: 'forbidden' });
            try {
                await warmAudit().catch(() => {});
                return jsonResponse(200, { ok: true, ...store.query(filtersOf(request)), chain: auditChain() });
            }
            catch (error) {
                return jsonResponse(500, { ok: false, error: String(error?.message ?? error) });
            }
        }, 'dsh-auto-approval-frame: audit query route');
        // 页面把刷新拆成两段：先画列表（`counts=0`），再单问这一句补「共 N 条」。
        // 分开走是因为计数要读全部分片，账本越长越慢；列表只要最近那几段。
        register(AUDIT_COUNTS_ROUTE, ['GET'], async (request) => {
            if (!isTrustedLedgerRequest(request))
                return jsonResponse(403, { ok: false, error: 'forbidden' });
            try {
                await warmAudit().catch(() => {});
                return jsonResponse(200, { ok: true, ...store.counts(filtersOf(request)) });
            }
            catch (error) {
                return jsonResponse(500, { ok: false, error: String(error?.message ?? error) });
            }
        }, 'dsh-auto-approval-frame: audit counts route');
        register(AUDIT_EXPORT_ROUTE, ['GET'], async (request) => {
            if (!isTrustedLedgerRequest(request))
                return jsonResponse(403, { ok: false, error: 'forbidden' });
            try {
                const format = new URL(request.url).searchParams.get('format') === 'md' ? 'md' : 'jsonl';
                return new Response(store.exportText(filtersOf(request), format), {
                    status: 200,
                    headers: {
                        'content-type': format === 'md' ? 'text/markdown; charset=utf-8' : 'application/x-ndjson; charset=utf-8',
                        'content-disposition': `attachment; filename="auto-approval-frame-audit.${format === 'md' ? 'md' : 'jsonl'}"`,
                        'cache-control': 'no-store',
                    },
                });
            }
            catch (error) {
                return jsonResponse(500, { ok: false, error: String(error?.message ?? error) });
            }
        }, 'dsh-auto-approval-frame: audit export route');
        register(AUDIT_CLEAR_ROUTE, ['POST'], async (request) => {
            if (!isTrustedLedgerRequest(request))
                return jsonResponse(403, { ok: false, error: 'forbidden' });
            try {
                store.clear();
                return jsonResponse(200, { ok: true });
            }
            catch (error) {
                return jsonResponse(500, { ok: false, error: String(error?.message ?? error) });
            }
        }, 'dsh-auto-approval-frame: audit clear route');
        // 模拟审批：把一条命令喂给判定链，逐步回它在每一关的落点。不调模型，
        // 所以它答的是「为什么会这样」，不是「AI 会不会同意」。
        register(EXPLAIN_ROUTE, ['GET'], async (request) => {
            if (!isTrustedLedgerRequest(request))
                return jsonResponse(403, { ok: false, error: 'forbidden' });
            const input = (new URL(request.url).searchParams.get('q') ?? '').trim();
            if (input === '')
                return jsonResponse(400, { ok: false, error: '给一条命令或路径再模拟' });
            if (input.length > 2_000)
                return jsonResponse(400, { ok: false, error: '模拟审批的输入上限 2000 字' });
            return jsonResponse(200, { ok: true, ...explain(input) });
        }, 'dsh-auto-approval-frame: dry-run route');
        // 审批卡上的「AI 解读」：只把命令翻成人话，不给放行／拒绝结论。
        // 不写台账、不进判定链；模型不可用时只回错误，卡片照旧。
        register(EXPLAIN_COMMAND_ROUTE, ['POST'], async (request) => {
            if (!isTrustedLedgerRequest(request))
                return jsonResponse(403, { ok: false, error: 'forbidden' });
            let body;
            try {
                const buffer = request.body?.buffer ?? Buffer.from(await request.arrayBuffer());
                body = JSON.parse(buffer.toString('utf8') || '{}');
            }
            catch {
                return jsonResponse(400, { ok: false, error: '请求体不是 JSON' });
            }
            const command = typeof body?.command === 'string' ? body.command.trim() : '';
            if (command === '')
                return jsonResponse(400, { ok: false, error: '没有命令可解读' });
            // 会话由 callId 反查：解读与评审必须用同一个模型，不另配一套 provider。
            const callId = typeof body?.callId === 'string' && body.callId !== '' ? body.callId : '';
            // 框架已知的语法事实随卡存过：先告诉模型，再在回话最前面原样给出——
            // 模型可以解释用途，但不能把「正文会被 shell 先改」说成「没问题」。
            const syntax = callId === '' ? '' : String(cardDetailByCall.get(callId)?.syntax ?? '').trim();
            const promptCommand = syntax === ''
                ? command.slice(0, 8_000)
                : `框架已知：${syntax}\n\n${command.slice(0, 8_000)}`;
            // 只读这一次，不重试：重试会把一次点击变成多次模型开销。
            const result = await explainAction({
                llm,
                config,
                command: promptCommand,
                session: callId === '' ? undefined : sessionByCall.get(callId),
                // 冲突／关掉开关时不干预：解释调用不选档，完全沿用宿主默认。
                noThinking: explainEffort.allowEffort(),
                // 测试缝：宿主 LLM 包的最小替身，生产路径不传（见 frame/review.js）。
                kit: overrides.explainKit,
            });
            if (result.ok === true && syntax !== '')
                result.text = `框架已知：${syntax}\n${result.text}`;
            return jsonResponse(result.ok ? 200 : 502, result);
        }, 'dsh-auto-approval-frame: explain-command route');
        // 审批卡详情区的分区内容：卡头只留性质与原因，余下的（出处／目标／评审原话／
        // 评审看到）从这里取。只回当时算出的那几个字段，不碰判定链、不落台账；
        // 查不到就 404，卡片退回原样。
        register(CARD_DETAIL_ROUTE, ['GET'], async (request) => {
            if (!isTrustedLedgerRequest(request))
                return jsonResponse(403, { ok: false, error: 'forbidden' });
            const callId = (new URL(request.url).searchParams.get('callId') ?? '').trim();
            if (callId === '')
                return jsonResponse(400, { ok: false, error: '没有 callId' });
            const detail = cardDetailByCall.get(callId);
            if (detail === undefined)
                return jsonResponse(404, { ok: false, error: '这张卡没有分区详情' });
            return jsonResponse(200, { ok: true, ...detail });
        }, 'dsh-auto-approval-frame: card detail route');
        // 审计卡上就地加一条工具规则：`match`＝工具名，档位＝用户在卡上点的那一档。
        // 只写**用户行**：预设行由 policy 侧按事实合成，写进配置等于下次启动后变成两行。
        // 同名的用户行已经存在就改它那一行（不新增第二行），删过的那行改档时一并复活。
        register(TOOL_RULE_ROUTE, ['POST'], async (request) => {
            if (!isTrustedLedgerRequest(request))
                return jsonResponse(403, { ok: false, error: 'forbidden' });
            let body;
            try {
                const buffer = request.body?.buffer ?? Buffer.from(await request.arrayBuffer());
                body = JSON.parse(buffer.toString('utf8') || '{}');
            }
            catch {
                return jsonResponse(400, { ok: false, error: '请求体不是 JSON' });
            }
            const toolName = typeof body?.toolName === 'string' ? body.toolName.trim() : '';
            const action = typeof body?.action === 'string' ? body.action.trim() : '';
            // 工具名会原样进规则表并参与匹配：换行／制表符会在表里变成两行，直接拒。
            if (toolName === '' || toolName.length > 120 || /[\r\n\t]/.test(toolName))
                return jsonResponse(400, { ok: false, error: '工具名不合法（空、超 120 字或带换行）' });
            if (!RULE_ACTIONS.includes(action))
                return jsonResponse(400, { ok: false, error: `档位不认识：${action}（在册：${RULE_ACTIONS.join('／')}）` });
            if (typeof settings?.update !== 'function')
                return jsonResponse(503, { ok: false, error: '宿主没有提供写配置的通道' });
            // 盘上的用户行才是这一张表的真源：宿主 describe 读不到时才退回当前生效配置。
            let rows;
            try {
                const row = settings?.describe?.().find?.(entry => entry.ns === SETTINGS_NS);
                rows = Array.isArray(row?.value?.toolRules)
                    ? row.value.toolRules
                    : (Array.isArray(config.toolRules) ? config.toolRules : []);
            }
            catch {
                rows = Array.isArray(config.toolRules) ? config.toolRules : [];
            }
            const next = rows.map(item => (item !== null && typeof item === 'object' ? { ...item } : item));
            const seat = next.findIndex(item => item !== null && typeof item === 'object'
                && String(item.preset ?? '') === '' && String(item.match ?? '').trim() === toolName);
            let created = false;
            if (seat >= 0)
                next[seat] = { ...next[seat], action, enabled: true, removed: false };
            else {
                next.push({ plane: 'tool', match: toolName, action });
                created = true;
            }
            const check = validateRuleRows(next, 'tool');
            if (!check.ok)
                return jsonResponse(400, { ok: false, error: '规则行不合法', violations: check.errors });
            try {
                await settings.update(SETTINGS_NS, { toolRules: next });
            }
            catch (error) {
                return jsonResponse(502, { ok: false, error: `写配置失败：${String(error?.message ?? error)}` });
            }
            // 真宿主会回推 settings/document-updated；这里主动重取一次，界面刷新后规则就已生效，
            // 不必等下一次重启才看到这张卡变成「已加规则」。
            applyStoredRow();
            return jsonResponse(200, { ok: true, toolName, action, created, count: next.length });
        }, 'dsh-auto-approval-frame: tool rule route');
        // 脚本行：审计卡上「放行这个脚本」与命令安全表里「改回只认命令」共用一条通道。
        // body.match＝命令前缀（`build.bat` / `python tools/deploy.py`），body.bind 三态：
        //   缺键＝不碰绑定；null＝去掉绑定（只认命令）；{ path, hash }＝绑到批过的那份内容。
        // 只写用户行：预设行没有条件文本，也从不由人点名某个文件。
        register(SCRIPT_RULE_ROUTE, ['POST'], async (request) => {
            if (!isTrustedLedgerRequest(request))
                return jsonResponse(403, { ok: false, error: 'forbidden' });
            let body;
            try {
                const buffer = request.body?.buffer ?? Buffer.from(await request.arrayBuffer());
                body = JSON.parse(buffer.toString('utf8') || '{}');
            }
            catch {
                return jsonResponse(400, { ok: false, error: '请求体不是 JSON' });
            }
            const match = typeof body?.match === 'string' ? body.match.trim() : '';
            // 命令前缀会原样进表并参与逐词匹配：换行／制表符会把它变成两行，直接拒。
            if (match === '' || match.length > 500 || /[\r\n\t]/.test(match))
                return jsonResponse(400, { ok: false, error: '命令不合法（空、超 500 字或带换行）' });
            const action = typeof body?.action === 'string' && body.action.trim() !== ''
                ? body.action.trim() : 'release';
            if (!RULE_ACTIONS.includes(action))
                return jsonResponse(400, { ok: false, error: `档位不认识：${action}（在册：${RULE_ACTIONS.join('／')}）` });
            const bindGiven = body !== null && typeof body === 'object' && Object.hasOwn(body, 'bind');
            const bind = body?.bind;
            // 指纹形状在写盘前先验：长度不对的串进了表，判定时永远比不上，行会静默失效。
            if (bindGiven && bind !== null && bind !== undefined) {
                const hash = String(bind?.hash ?? '').trim();
                const path = String(bind?.path ?? '').trim();
                if (!/^[0-9a-f]{64}$/.test(hash))
                    return jsonResponse(400, { ok: false, error: '内容指纹不合法（要 64 位十六进制 sha256）' });
                if (path === '')
                    return jsonResponse(400, { ok: false, error: '缺少脚本路径：没有路径就不知道绑的是哪个文件' });
            }
            if (typeof settings?.update !== 'function')
                return jsonResponse(503, { ok: false, error: '宿主没有提供写配置的通道' });
            let rows;
            try {
                const row = settings?.describe?.().find?.(entry => entry.ns === SETTINGS_NS);
                rows = Array.isArray(row?.value?.commandRules)
                    ? row.value.commandRules
                    : (Array.isArray(config.commandRules) ? config.commandRules : []);
            }
            catch {
                rows = Array.isArray(config.commandRules) ? config.commandRules : [];
            }
            const next = rows.map(item => (item !== null && typeof item === 'object' ? { ...item } : item));
            const seat = next.findIndex(item => item !== null && typeof item === 'object'
                && String(item.preset ?? '') === '' && String(item.match ?? '').trim() === match);
            let created = false;
            if (seat >= 0) {
                next[seat] = { ...next[seat], action, enabled: true, removed: false };
            }
            else {
                // 只改绑定、不新建：表里没有这一行却要「去掉绑定」，那是前端状态过期，
                // 静默造一行出来等于替用户加规则。
                if (bindGiven && (bind === null || bind === undefined))
                    return jsonResponse(404, { ok: false, error: '命令安全表里没有这一行：先去审计那条记录上放行' });
                next.push({ plane: 'command', match, action });
                created = true;
            }
            const at = created ? next.length - 1 : seat;
            if (bindGiven) {
                if (bind === null || bind === undefined) {
                    const { bind: _dropped, ...rest } = next[at];
                    next[at] = rest;
                }
                else {
                    next[at] = { ...next[at], bind: { path: String(bind.path).trim(), hash: String(bind.hash).trim() } };
                }
            }
            const check = validateRuleRows(next, 'command');
            if (!check.ok)
                return jsonResponse(400, { ok: false, error: '规则行不合法', violations: check.errors });
            try {
                await settings.update(SETTINGS_NS, { commandRules: next });
            }
            catch (error) {
                return jsonResponse(502, { ok: false, error: `写配置失败：${String(error?.message ?? error)}` });
            }
            applyStoredRow();
            const written = next[at];
            return jsonResponse(200, {
                ok: true, match, action, created,
                bind: written?.bind ?? null,
                count: next.length,
            });
        }, 'dsh-auto-approval-frame: script rule route');
        // What the code floor forbids, and which trust rows survived validation:
        // the rule table shows these as read-only context so the operator can see
        // what a row can and cannot overturn.
        register(FRAME_ROUTE, ['GET'], async (request) => {
            if (!isTrustedLedgerRequest(request))
                return jsonResponse(403, { ok: false, error: 'forbidden' });
            const roots = resolveRoots(process.cwd(), config);
            const shape = rule => ({
                match: rule.match,
                read: rule.read ?? '',
                write: rule.write ?? '',
                delete: rule.delete ?? '',
            });
            return jsonResponse(200, {
                ok: true,
                mode: config.mode,
                debug: config.debug,
                gatedPresets: config.gatedPresets,
                missingGatedPresets: gatedMissing(),
                presetSurfaceMissing: presetSurfaceGone,
                // B12 判据 3／判据 4：损坏格与迁移告知格在此出页面——损坏非空＝当前
                // 生效的是上一次合法配置；告知只在第一次出现的那次会话里可见。
                configVersion: configVersionOf(config),
                effectiveVersion,
                configDamage,
                migrationNotice: migrationNoticeVisible,
                presetOptions: permissionOptionsOf(permissionPresets),
                // 五个平面的**生效表**（预设行＋用户行合成）都从宿主这里出一份：
                // 页面渲染它，不再自己拼第二份预设清单（两份预设清单＝迟早对不上）。
                rows: Object.fromEntries(RULE_PLANES.map(plane => [plane,
                    effectiveRows(config, plane, roots).map(rule => ({
                        id: rule.id,
                        preset: rule.preset ?? '',
                        label: rule.label ?? '',
                        match: rule.match,
                        action: rule.action,
                        // 命令面一行一条命令——`note` 是这一行的说明，页面把它摆在
                        // 命令行下方（命令面不再用 `match` 充当说明）。
                        note: rule.note ?? '',
                        read: rule.read ?? '',
                        write: rule.write ?? '',
                        delete: rule.delete ?? '',
                        // 网络面四格按动作各点一档，跟文件面的读／写／删是两套字段；
                        // 少映射一格，页面就当这行没表态、拿整行档折进四格显示——
                        // 显示与判定对不上，正是「看着全 AI、判出来问人」的根。
                        download: rule.download ?? '',
                        'remote-read': rule['remote-read'] ?? '',
                        upload: rule.upload ?? '',
                        'remote-exec': rule['remote-exec'] ?? '',
                        enabled: rule.enabled !== false,
                        // 可降档：这一族允许因「任务授权已点名落点」把 ask 改交模型判。
                        // 页面据此显示标记——不显示就等于用户看不见哪一族会被降，又是表外规则。
                        downgradable: rule.downgradable === true,
                        // 出厂基准：页面靠它决定这一行显不显示那一格（关掉之后也要看得见，才能再打开）。
                        downgradableFloor: rule.downgradableFloor === true,
                        // 内容绑定（命令面才有）：页面靠它显示「命令+内容匹配」并给出「改成只认命令」。
                        // 没有这一项就只是「命令匹配」，页面不另存一份状态。
                        bind: rule.bind ?? null,
                        // 读不出来的行也要出现在页面上并写明原因——静默丢行＝悄悄放开它拦的东西（F13）。
                        invalid: rule.invalid ?? '',
                    }))])),
                trusted: roots.trusted.map(shape),
                dshOpen: roots.dshOpen.map(shape),
                rejected: roots.rejectedTrusted,
            });
        }, 'dsh-auto-approval-frame: frame overview route');
        // 页面的敏感规则编辑面：盘上是密文，页面上要明文。
        // `open` 只解不写；`seal` 先在明文上过保存闸再封——坏正则不能因为先被密封就绕过验证。
        register(RULES_CODEC_ROUTE, ['POST'], async (request) => {
            if (!isTrustedLedgerRequest(request))
                return jsonResponse(403, { ok: false, error: 'forbidden' });
            let body;
            try {
                const buffer = request.body?.buffer ?? Buffer.from(await request.arrayBuffer());
                body = JSON.parse(buffer.toString('utf8') || '{}');
            }
            catch {
                return jsonResponse(400, { ok: false, error: '请求体不是 JSON' });
            }
            if (body?.plane !== 'sensitive' || (body.op !== 'open' && body.op !== 'seal'))
                return jsonResponse(400, { ok: false, error: '只接敏感面的 open／seal' });
            const rows = body.rows;
            if (!Array.isArray(rows) || rows.length > 500)
                return jsonResponse(400, { ok: false, error: 'rows 不是行数组（上限 500）' });
            if (body.op === 'open') {
                const opened = openSensitiveRows(rows);
                return jsonResponse(200, { ok: true, rows: opened.rows, failed: opened.failed });
            }
            const check = validateRuleRows(rows, 'sensitive');
            if (!check.ok)
                return jsonResponse(400, { ok: false, error: '规则行不合法', violations: check.errors });
            return jsonResponse(200, { ok: true, rows: sealSensitiveRows(rows) });
        }, 'dsh-auto-approval-frame: sensitive rule codec route');
        // 敏感信息表：token、检测器、字符数、出处、回写开关。
        // 明文**默认不出这张接口**（只给 head 4 字与长度）；要看完整明文，得带着
        // 那一枚 token 单独取一次，并且每一笔都进台账——「谁看过哪条凭据」是可查的。
        register(SECRETS_ROUTE, ['GET', 'POST'], async (request) => {
            if (!isTrustedLedgerRequest(request))
                return jsonResponse(403, { ok: false, error: 'forbidden' });
            const url = new URL(request.url);
            if (request.method === 'GET') {
                const reveal = url.searchParams.get('token') ?? '';
                if (reveal !== '') {
                    const plain = vault.plainOf(reveal);
                    if (plain === undefined)
                        return jsonResponse(404, { ok: false, error: '映射表里没有这枚占位符' });
                    trace({
                        category: 'sensitive', eventType: 'sensitive.revealed', decision: 'info',
                        layer: 'redact', token: reveal, message: `明文被查看一次：${reveal}`,
                    });
                    return jsonResponse(200, { ok: true, token: reveal, plain });
                }
                return jsonResponse(200, {
                    ok: true,
                    entries: vault.list(),
                    // 已标误报：只给 token、分类、字数、时刻，永远不含明文。
                    ignored: vault.listIgnored(),
                    autoRestore: config.autoRestoreSecrets === true,
                    limits: vault.limits(),
                    // 表写不下去时页面要能说实话：只给可写性与路径，不给内容。
                    storage: vault.storage(),
                });
            }
            let body;
            try {
                const buffer = request.body?.buffer ?? Buffer.from(await request.arrayBuffer());
                body = JSON.parse(buffer.toString('utf8') || '{}');
            }
            catch {
                return jsonResponse(400, { ok: false, error: '请求体不是 JSON' });
            }
            // 页面只有前四字：按完整明文找条目（邮箱地址、密钥后半段）只能在这一侧做。
            // 只回命中的 token，不回明文——搜索不是第二条读取口子；也不记台账，免得搜索词本身进账。
            if (typeof body.search === 'string') {
                return jsonResponse(200, { ok: true, tokens: vault.matchPlains(body.search) });
            }
            // 批量揭示：已选范围内一次取回明文，上限 50 条。
            // 边界与单条一致——明文只回这一次、只进这一页；台账只记一条，记条数与占位符清单，
            // 不记明文。「谁一次看了哪些」照样可查，账本也不会因为五十条变成五十笔。
            if (Array.isArray(body.reveal)) {
                const tokens = [...new Set(body.reveal.filter(item => typeof item === 'string' && item !== ''))];
                if (tokens.length === 0 || tokens.length > 50)
                    return jsonResponse(400, { ok: false, error: 'reveal 要 1—50 枚占位符' });
                const plains = {};
                const missing = [];
                for (const token of tokens) {
                    const plain = vault.plainOf(token);
                    if (plain === undefined)
                        missing.push(token);
                    else
                        plains[token] = plain;
                }
                trace({
                    category: 'sensitive', eventType: 'sensitive.revealed-batch', decision: 'info',
                    layer: 'redact',
                    message: `批量查看明文一次：${Object.keys(plains).length} 条（${tokens.join(' ')}）`,
                });
                return jsonResponse(200, { ok: true, plains, missing });
            }
            // 主动登记一串明文：写进本机加密表之后，命令、文件、工具输出里再出现这串即被遮成占位符。
            // 下限 6 个字符——更短的串（常见词、单字）会把正常正文一起遮掉，那是「遮不住」的反面灾难。
            if (body.add === true) {
                // 两端空格要削掉：粘贴常带一个尾空格，带进去就遮不到原来那串了。
                const plain = typeof body.plain === 'string' ? body.plain.trim() : '';
                const label = typeof body.label === 'string' ? body.label.trim().slice(0, 40) : '';
                if (plain.trim().length < 6)
                    return jsonResponse(400, { ok: false, error: '至少 6 个字符：太短的串会把正常正文也遮掉' });
                // 已经在表里就不重复登记：register 认得出同一条，但会顺手把 hits 加一、
                // 把 lastAt 刷新，一次没被真正用到的重复登记不该记成「又用到一次」。
                const seen = typeof vault.lookup === 'function' ? vault.lookup(plain) : undefined;
                if (seen !== undefined)
                    return jsonResponse(200, {
                        ok: false, already: true, token: seen.token,
                        error: `这串已经在表里了（占位符 ${seen.token}，分类「${seen.label}」），不用重复登记`,
                    });
                // 手动登记＝「这段确实是秘密」：先前被判过误报的话，这里把它撤回来。
                // 不撤就是两处各说一半——表里加了一条，清单还说「不是秘密」，遮罩照旧放过它。
                vault.unmarkPlain(plain);
                const token = vault.register(plain, {
                    detector: 'custom', label: label || '自定义明文', source: 'manual',
                });
                if (token === undefined)
                    return jsonResponse(400, { ok: false, error: '这段明文没存进表：它可能本身就是占位符、太长，或表写不下去' });
                trace({
                    category: 'sensitive', eventType: 'sensitive.vault-registered', decision: 'info',
                    layer: 'redact', token,
                    message: `手动登记一条明文：${label || '自定义明文'}（${plain.length} 字）`,
                });
                return jsonResponse(200, { ok: true, token });
            }
            // F08 受控回填：授权在这张表上签发——一个会话＋一个目的文件＋一种用途＋
            // 一段有效期（默认 10 分钟）＋一次性。没有这张证，回填腿一个字节都不写。
            if (body.grant === true) {
                const purpose = typeof body.purpose === 'string' && body.purpose !== ''
                    ? body.purpose : RESTORE_PURPOSE;
                const issued = vault.grantUse(String(body.token ?? ''), {
                    sessionId: String(body.sessionId ?? ''),
                    destination: String(body.destination ?? ''),
                    purpose,
                    ttlMs: Number.isFinite(body.ttlMinutes) ? Math.max(1, body.ttlMinutes) * 60_000 : undefined,
                    once: body.once !== false,
                    // 判据 4（接 的尾巴）：签发时就把「被批准的是哪一次调用、什么效果」写进证。
                    // 回填腿拿同一个 callId／同一个效果 hash 才消费得到；只接一侧会让全部消费判 grant.call。
                    callId: typeof body.callId === 'string' && body.callId !== '' ? body.callId : undefined,
                    effectHash: typeof body.effectHash === 'string' && body.effectHash !== '' ? body.effectHash : undefined,
                });
                trace({
                    category: 'sensitive',
                    eventType: issued.ok === true ? 'sensitive.granted' : 'sensitive.grant-refused',
                    decision: issued.ok === true ? 'info' : 'blocked',
                    layer: 'redact',
                    token: String(body.token ?? ''),
                    message: issued.ok === true
                        ? `签发一次回填授权：会话 ${body.sessionId} → ${body.destination}（用途 ${purpose}${body.once === false ? '，可复用' : '，一次性'}）`
                        : `回填授权没签出去：${issued.reason}`,
                });
                return jsonResponse(issued.ok === true ? 200 : 400, issued);
            }
            // 批量删除（页面勾选多条）：一次事务落盘——逐条走单条接口会把 N 条变成 N 次写。
            // 返回删掉的条数与 token，页面据此把选中项清掉；不认识的 token 跳过，不算失败。
            if (body.remove === true && Array.isArray(body.tokens)) {
                const gone = vault.removeMany(body.tokens);
                if (gone.reason !== undefined)
                    return jsonResponse(400, { ok: false, error: gone.reason });
                trace({
                    category: 'sensitive', eventType: 'sensitive.vault-removed-many', decision: 'info',
                    layer: 'redact',
                    message: `批量删掉 ${gone.removed} 条映射：占位符从此换不回明文`,
                });
                return jsonResponse(200, { ok: true, ...gone });
            }
            // 标为误报：这段不是秘密。记进清单（只存分类与字数，不存明文），
            // 并把表里那条一起清掉——清单说「不是秘密」而表里还留着它，等于一个地方说两句相反的话。
            // 从此同一段文字不再遮、不再铸条目：这才真正止住「删了又回来」。
            if (Array.isArray(body.ignore)) {
                const tokens = [...new Set(body.ignore.filter(item => typeof item === 'string' && item !== ''))];
                if (tokens.length === 0 || tokens.length > 50)
                    return jsonResponse(400, { ok: false, error: 'ignore 要 1—50 枚占位符' });
                const result = vault.markIgnored(tokens);
                if (result.ok !== true)
                    return jsonResponse(400, { ok: false, error: result.reason ?? '写不下去' });
                trace({
                    category: 'sensitive', eventType: 'sensitive.false-positive', decision: 'info',
                    layer: 'redact',
                    message: `标为误报 ${result.marked} 条（${result.tokens.join(' ')}）：这几段以后不再遮`,
                });
                return jsonResponse(200, { ok: true, marked: result.marked, tokens: result.tokens });
            }
            // 撤回误报：那段以后照旧遮、照旧铸条目。
            if (Array.isArray(body.unignore)) {
                const tokens = [...new Set(body.unignore.filter(item => typeof item === 'string' && item !== ''))];
                if (tokens.length === 0 || tokens.length > 50)
                    return jsonResponse(400, { ok: false, error: 'unignore 要 1—50 枚占位符' });
                const result = vault.unmarkIgnored(tokens);
                if (result.ok !== true)
                    return jsonResponse(400, { ok: false, error: result.reason ?? '写不下去' });
                trace({
                    category: 'sensitive', eventType: 'sensitive.false-positive-restored', decision: 'info',
                    layer: 'redact',
                    message: `撤回误报 ${result.restored} 条（${result.tokens.join(' ')}）：这几段以后照旧遮`,
                });
                return jsonResponse(200, { ok: true, restored: result.restored, tokens: result.tokens });
            }
            if (body.clear === true) {
                const cleared = vault.clear();
                trace({
                    category: 'sensitive', eventType: 'sensitive.vault-cleared', decision: 'info',
                    layer: 'redact', message: `清空敏感映射表：${cleared} 条（旧占位符从此换不回明文）`,
                });
                return jsonResponse(200, { ok: true, cleared });
            }
            if (typeof body.token === 'string' && body.token !== '') {
                if (body.remove === true) {
                    const gone = vault.remove(body.token);
                    trace({
                        category: 'sensitive', eventType: 'sensitive.vault-removed', decision: 'info',
                        layer: 'redact', token: body.token, message: `删掉一条映射：${body.token}`,
                    });
                    return jsonResponse(200, { ok: gone });
                }
                return jsonResponse(200, { ok: vault.setRestore(body.token, body.restore === true) });
            }
            return jsonResponse(400, { ok: false, error: '要带 token，或者 clear／ignore／unignore／reveal／search' });
        }, 'dsh-auto-approval-frame: secret vault route');
        register(MODELS_ROUTE, ['GET'], async (request) => {
            if (!isTrustedLedgerRequest(request))
                return jsonResponse(403, { ok: false, error: 'forbidden' });
            try {
                const catalog = readModelGroups(DSH_HOME_PATH());
                return jsonResponse(200, { ok: true, ...catalog });
            }
            catch (error) {
                return jsonResponse(500, { ok: false, error: String(error?.message ?? error) });
            }
        }, 'dsh-auto-approval-frame: model catalog route');
    };
    const connection = anyCtx.get?.('connection');
    if (connection?.fetch?.register !== undefined) {
        bindAuditRoutes(anyCtx, connection);
    }
    else if (typeof anyCtx.inject === 'function') {
        anyCtx.inject(['connection'], (connCtx) => {
            const late = connCtx.get('connection');
            if (late?.fetch?.register !== undefined)
                bindAuditRoutes(connCtx, late);
        });
    }

    anyCtx.on('settings/document-updated', (ns) => {
        if (ns === SETTINGS_NS)
            applyStoredRow();
        // 本插件开关与 llm-pi-ai 用户层都走这个事件；guard 自己读用户层判空，
        // 写完后下一趟 ops 为空就停，不会因自己的写无限重跑。
        void explainEffort.rerun().catch(() => {});
    });
    anyCtx.on('session/disposed', (session) => {
        pending.dropSession(session?.id);
        receipts.dropSession(session?.id);
        humanAnswers.delete(session?.id);
        for (const key of [...dispositions.keys()])
            if (key.startsWith(`${session?.id}|`))
                dispositions.delete(key);
    });

    function trace(record) {
        // 子会话可见性：落账统一收口在这里。originByCall 在 pre-execute 按 callId 记下执行者
        // （子会话）自己的 ID 与显示名；子代理执行的行，除根会话 sessionId（归集口径，不动）外补这两项。
        // 所有 trace 点自动带上，新增落账点也不用逐个补。查不到（簿记行／无 callId）就不写。
        const origin = originByCall.get(String(record?.toolCallId ?? ''));
        if (origin !== undefined && record.originSessionId === undefined)
            record = { ...record, originSessionId: origin.id,
                ...(origin.name === '' ? {} : { originSessionName: origin.name }) };
        const written = store.append(record);
        if (written.ok === false && config.debug)
            console.warn(`[dsh-auto-approval-frame] audit write failed: ${written.reason}`);
        return written;
    }

    // aaf_secret：模型开口要真值的唯一入口——落进一个文件，或交给一条子进程。
    // 注册失败不让整帧倒下：没有它，遮罩与判定照旧，只是模型没法自己开口。
    let disposeSecretTool = null;
    try {
        const toolService = anyCtx.get('tools');
        if (typeof toolService?.register === 'function') {
            disposeSecretTool = toolService.register(createSecretTool({
                vault,
                trace,
                rootsOf: exec => resolveRoots(exec?.agent?.session?.header?.cwd ?? process.cwd(), config),
                sessionIdOf: exec => rootSessionId(exec, parentAgent) ?? null,
                probe: overrides.probe,
            }));
        }
    }
    catch (error) {
        console.warn(`[dsh-auto-approval-frame] aaf_secret 注册失败，模型暂时无法开口要真值：${String(error?.message ?? error)}`);
    }
    if (typeof disposeSecretTool === 'function') {
        // 卸载腿挂 fiber：cordis 4 的 Events 表没有 `dispose` 事件，老写法 `ctx.on('dispose', …)`
        // 的回调永不触发——热重载后 `aaf_secret` 重复注册抛 ToolCompositionError，
        // 插件只 warn 一声，模型开口要真值时就没有工具了。
        // effect 的 execute 返回的 disposer 会在 fiber 卸载时倒序执行（vendor/cordis/src/fiber.ts:437-443）。
        anyCtx.effect(() => disposeSecretTool, 'dsh-auto-approval-frame: aaf_secret 注册卸载腿');
    }

    /** 判据 5：评审说不清的原因，弹框里说人话；没有映射就原样给码，不编。 */
    const UNABLE_TEXT = {
        timeout: '评审超时',
        cancelled: '评审被取消',
        schema_invalid: '评审输出不成形',
        reviewer_unable: 'AI 给不出可核的依据',
        context_too_large: '证据太多超出上下文',
    };

    /** unable 分两档——框架没证出来（readProofWhy 非空）／评审判不了（其余）。
     *  只对**含读段**的调用分档：写／删／外传不谈「只读证」，文案维持原样。
     *  两档都仍转人；这里只决定台账档位与弹框文案，不改放不放。 */
    function unableTierOf(verdict, facts) {
        if (verdict?.status !== 'unable' || facts?.hasReadSegment !== true)
            return undefined;
        return String(facts?.readProofWhy ?? '') !== '' ? 'framework' : 'reviewer';
    }

    /** 没送审的卡头：一句话说死「没送」，再接成因与缺口数字。
     *  两种成因（脚本正文档不下／证据总额超预算）结果相同——一个字都没进模型，
     *  所以首句统一写「没送 AI 评审」，不给人「是不是送了一部分」的余地。
     *  数字全从证据账里取，取不到就只说「证据不完整」，不许自己编。 */
    function notSentText(projected) {
        if (projected?.tooLarge === true)
            return `没送 AI 评审：证据合计 ${projected.needed} 字，超过预算 ${projected.cap} 字｜需要你确认`;
        const truncations = Array.isArray(projected?.truncations) ? projected.truncations : [];
        const script = truncations.find(item => item?.reason === 'script-too-large');
        if (script !== undefined)
            return `没送 AI 评审：脚本正文 ${script.lost} 字，预算 ${Number(projected?.cap ?? 0)} 字装不下｜需要你确认`;
        const missing = Array.isArray(projected?.incomplete) ? projected.incomplete : [];
        return `没送 AI 评审：${missing.length > 0 ? missing[0] : '证据不完整'}｜需要你确认`;
    }

    /** * 判据 5：弹框第一句必须说清「是谁在问」——AI 升级／内置规则／自定义规则
     * 三种来源三种写法。过去固定写「预设行」：AI 判不了升上来的人，看到的是旧名。
     */
    /** 把证据截断记录翻成人话：字段名保留，数字说清。 */
    function humanizeIncomplete(text) {
        return String(text ?? '')
            .replace(/segments\[\d+\]\./g, '')
            .replace(/argv\[\d+\]/g, '参数')
            .replace(/operands\[\d+\]/g, '操作数')
            .replace(/未全送达/g, '没送全')
            .replace(/保留 (\d+) 字，另有 (\d+) 字未包含/g, '只送了前 $1 字，少了 $2 字')
            .trim();
    }

    /** 问框里把实际目标摆出来（尤其是运行时展开/开关误判出来的路径）。 */
    function targetTextsOf(targets) {
        const list = Array.isArray(targets)
            ? targets.filter(target => target !== null && typeof target === 'object') : [];
        if (list.length === 0)
            return [];
        // 同一条命令里同一个目标会按段重复出现（三段各引用一次 `$F` 就是三条）。先按显示文本
        // 去重再截前三个：否则卡上「$F（运行时展开）」原样列三遍，看不出到底碰了几个东西。
        const seen = new Set();
        const texts = [];
        for (const target of list) {
            const path = String(target.path ?? target.input ?? '');
            if (path === '')
                continue;
            const real = String(target.realPath ?? '');
            const dynamic = target.dynamic === true ? '（运行时展开）' : '';
            const text = real !== '' && real.toLowerCase() !== path.toLowerCase()
                ? `${path}（实际 ${real}）${dynamic}`
                : `${path}${dynamic}`;
            if (seen.has(text))
                continue;
            seen.add(text);
            texts.push(text);
        }
        return texts;
    }

    function targetNoteOf(targets) {
        const texts = targetTextsOf(targets);
        if (texts.length === 0)
            return '';
        const shown = texts.slice(0, 3);
        const more = texts.length > shown.length ? ` 等 ${texts.length} 个` : '';
        return `目标：${shown.join('、')}${more}`;
    }

    /** 评审到底看到了什么：读同一份 visibility（证据投影算一次），不在这里另猜。 */
    function evidenceNoteOf(visibility, evidenceChars) {
        if (visibility === undefined || visibility === null)
            return '';
        // 四段固定出现、一段不缺：以前是一串 if，遇到 absent 就返回空串，整格从卡上消失，
        // 人看到的是「这张卡没有这一项」，而不是「这一项是零」。
        const command = visibility.command === 'full' ? '命令全文 ✓'
            : visibility.command === 'partial' ? '命令有截断' : '命令未送';
        const body = visibility.scriptBody === 'included' ? '代码正文 在命令里 ✓'
            : visibility.scriptBody === 'partial' ? '代码正文 有截断'
                : visibility.scriptBody === 'not-supplied' ? '代码正文 未送（来自外部文件）'
                    : visibility.scriptBody === 'piped' ? '代码正文 管道喂入' : '代码正文 无';
        const write = visibility.writeContent === 'included' ? '写入内容 有（已送）'
            : visibility.writeContent === 'partial' ? '写入内容 有截断' : '写入内容 无';
        const size = Number(evidenceChars ?? 0);
        const scale = size > 0 ? `证据 ${size} 字` : '证据字数未记';
        return [command, body, write, scale].join('｜');
    }

    /** 动作词：卡上「写＋删」用的那两个字。 */
    const TARGET_OP_WORD = { read: '读', write: '写', delete: '删', rename: '改名', destroy: '销毁', exec: '执行' };
    const RESULT_WORD = { deny: '拒绝', ask: '人工', ai: 'AI', release: '允许' };

    /** 目标那一格：一处一行，同一路径的多个动作合并成「写＋删」。
     *  以前是一条「｜」串起来的句子，数字数 target 条目、列表按路径去重，两个口径对不上——
     *  写「本机 3 处」却只列出两条路径；路径一长整行也没法读。 */
    function targetCardOf({ targets, remoteHosts, remoteTargets } = {}) {
        const byPath = new Map();
        const localList = [];
        for (const target of (targets ?? [])) {
            if (target === null || typeof target !== 'object')
                continue;
            if (target.dynamic === true)
                continue;
            const path = String(target.path ?? target.input ?? '');
            if (path === '')
                continue;
            const word = TARGET_OP_WORD[String(target.opClass ?? '')] ?? '动';
            const at = byPath.get(path);
            if (at !== undefined) {
                if (!at.ops.includes(word))
                    at.ops.push(word);
                continue;
            }
            const item = { path, ops: [word] };
            byPath.set(path, item);
            localList.push(item);
        }
        // 数字跟列表同一个口径：一个动作算一处，所以「写＋删」是两处、一条路径。
        const localCount = localList.reduce((sum, item) => sum + item.ops.length, 0);
        const hosts = [...new Set((remoteHosts ?? []).map(host => String(host ?? '')).filter(Boolean))];
        const remotePaths = [...new Set((remoteTargets ?? []).map(target => String(target?.path ?? '')).filter(Boolean))];
        // 列表上限：卡面已经是折叠的（默认只露一条），铺开的代价不再由列表长度决定，
        // 所以上限从 5 提到 20——旧上限让「本机 8 处」下面只列得 5 行，人对不上账。
        // 真超了就把被截掉的**动作数**单独报出来，卡面「1 条 + 另有 N 处」才能恒等于 localCount。
        const shown = localList.slice(0, 20);
        const localHidden = localCount - shown.reduce((sum, item) => sum + item.ops.length, 0);
        return { localCount, localList: shown, localHidden, remoteHosts: hosts, remotePaths: remotePaths.slice(0, 20) };
    }

    /** 详情区「命中规则」那一格：这一条命令上**说了话的每一行**，一行一条。
     *  两路合并，缺一路就少一半：
     *  ① 下界理由（`grant.reasons`）——把它抬到「问人／拒绝」的那几条，结果取 `grant.hits`
     *     记下的档位（行自己的档位可能被下界加严过，读行上的 `action` 会漏掉递归删除这种）。
     *  ② 表判命中（`walk.policy.hits`）里与这次结论同档的行——AI 档的卡上一条下界理由都没有，
     *     只走 ① 就只剩 `detail.rule` 那一行，也就永远没有「另有 N 条」可折：
     *     台账记着好几条理由而卡上只有一行，就是因为下界理由没并进来。
     *  允许行（`cd`／`echo` 这类）不算：它们在命中表里，但人要看的是「谁把它抬到这一档」。
     *  排序：理由行在前（跟台账 `reasonLabels` 同序），其余按档位从重到轻。 */
    const RESULT_RANK = { deny: 0, ask: 1, ai: 2, release: 3 };
    function hitRowsOf({ policy, config, roots, grant } = {}) {
        // 先给命中表建一份「行名 → 面／座位号」，理由行也要靠它补座位号。
        const seatByName = new Map();
        for (const item of (Array.isArray(policy?.hits) ? policy.hits : [])) {
            const row = item?.row ?? item;
            if (row === undefined || row === null)
                continue;
            const plane = String(row.plane ?? item?.plane ?? '');
            const name = String(row.label ?? row.match ?? '');
            if (name === '' || seatByName.has(name))
                continue;
            const seat = plane === '' ? -1
                : effectiveRows(config, plane, roots).findIndex(entry => entry.id === row.id);
            seatByName.set(name, { plane, seat });
        }
        const rows = [];
        const seen = new Set();
        // `fromReason`：这一行来自 grant 的理由清单，顺序以台账 `reasonLabels` 为准。
        // 记账理由（如 `recursive-delete`）本来就没有档位可排，拿档位排会把它推到末尾，
        // 于是卡面顺序和台账顺序对不上——两格要逐行对应，就只能让它保持原序。
        const push = (plane, name, result, rank, fromReason = false) => {
            if (name === '' || seen.has(name))
                return;
            seen.add(name);
            const at = seatByName.get(name);
            rows.push({
                plane: at?.plane ?? plane,
                // `label` 只装行名，跟台账 `reasonLabels` 逐字同源；座位号另开一格，
                // 由卡面拼成「第N条 行名」——它是给设置页对照用的，本来就随配置变。
                label: name,
                seat: at === undefined || at.seat < 0 ? null : at.seat + 1,
                result,
                rank,
                fromReason,
            });
        };
        for (const reason of (Array.isArray(grant?.reasons) ? grant.reasons : [])) {
            const name = reasonText(reason);
            // reasons 是全量标签：这里只读裁判层的表命中行来分辨它是不是「下界理由」。
            // 交模型／直接放行的行由下面表判那一路列，不在理由这一格冒充下界。
            const hit = (Array.isArray(policy?.hits) ? policy.hits : []).find(item =>
                String((item?.row ?? item)?.label ?? (item?.row ?? item)?.match ?? '') === name);
            const action = String(hit?.action ?? (hit?.row?.action) ?? '');
            // 记账理由（`recursive-delete`／`opaque-command` 这类）没有自己的表命中行：
            // 它只说明「因为什么」，档位是命中那几行给的。交模型／直接放行不进「下界理由」这一格。
            const shown = action === '' ? String(policy?.decision ?? '') : action;
            if (shown === 'release' || shown === 'ai')
                continue;
            push(reasonPlaneOf(reason), name, RESULT_WORD[shown] ?? '', RESULT_RANK[shown] ?? 9, true);
        }
        const decisionRank = RESULT_RANK[String(policy?.decision ?? '')] ?? 9;
        for (const [name, at] of seatByName) {
            const item = (policy.hits ?? []).find(entry => String((entry?.row ?? entry)?.label ?? (entry?.row ?? entry)?.match ?? '') === name);
            const action = String((item?.row ?? item)?.action ?? item?.action ?? '');
            if ((RESULT_RANK[action] ?? 9) > decisionRank)
                continue;
            push(at.plane, name, RESULT_WORD[action] ?? '', RESULT_RANK[action] ?? 9);
        }
        // 理由行保持原序（与台账同序），其余按档位从重到轻；`sort` 是稳定的，同档不动。
        const weight = row => (row.fromReason ? -1 : row.rank);
        return rows.sort((left, right) => weight(left) - weight(right)).map(({ rank, fromReason, ...rest }) => rest);
    }

    /** 详情区「命中引文」那一格：框架实际拆出来的那个东西，原样，不挑原文、不美化。
     *  对应关系不用另记——`grant.targetScopes`／`grant.segmentScopes` 已经按目标／段记了
     *  「这个理由落在哪一个上」，这里只是把它翻成路径或旗标。 */
    function hitQuotesOf({ policy, grant, targets, segments, remoteHosts } = {}) {
        const list = (Array.isArray(grant?.reasons) ? grant.reasons : []);
        const targetScopes = grant?.targetScopes ?? [];
        const segmentScopes = grant?.segmentScopes ?? [];
        const quotes = list.map(reason => {
            const atTarget = targetScopes.findIndex(scope => scope instanceof Map && scope.has(reason));
            if (atTarget >= 0) {
                const target = targets?.[atTarget];
                const path = String(target?.path ?? target?.input ?? '');
                if (path !== '')
                    return path;
            }
            // 网络面先取主机：同一条 reason 往往也落在 ssh 那一「段」上，段作用域先命中就会
            // 印出程序名（`ssh`），人看不到它要连哪台机器——「远端执行」这句话就没了证据。
            // 没有主机（外传公网这类）才回落到段作用域，取那一行真正拆出来的旗标或路径。
            if (reasonPlaneOf(reason) === 'network') {
                const host = String((remoteHosts ?? [])[0] ?? '');
                if (host !== '')
                    return host;
            }
            const atSegment = segmentScopes.findIndex(scope => scope instanceof Map && scope.has(reason));
            if (atSegment >= 0) {
                const segment = segments?.[atSegment];
                const flags = Array.isArray(segment?.flags)
                    ? segment.flags.filter(flag => String(flag).startsWith('-')) : [];
                if (flags.length > 0)
                    return flags.join(' ');
                const program = String(segment?.program ?? '');
                if (program !== '')
                    return program;
            }
            return '';
        });
        // 网络面真正拦人的表命中行（内网／公网／判不出的远端执行或上行格）要有一句引文：
        // 取它连的那台主机。内部码被过滤后，这一档的引文不能跟着没——按表行补上，
        // 跟「命中规则」格里那一行同源。放行档（本地／具名允许行）不配引文。
        const decisionRank = { deny: 0, ask: 1, ai: 2, release: 3 };
        for (const hit of (Array.isArray(policy?.hits) ? policy.hits : [])) {
            const row = hit?.row ?? hit;
            if (String(row?.plane ?? hit?.plane ?? '') !== 'network')
                continue;
            const action = String(hit?.action ?? '');
            if ((decisionRank[action] ?? 9) > (decisionRank[String(policy?.decision ?? '')] ?? 9))
                continue;
            const host = String((remoteHosts ?? [])[0] ?? '');
            if (host !== '')
                quotes.push(host);
        }
        return quotes;
    }

    /** 「卡在哪」那一行：三问结论＋依据有没有给＋是哪个模型。
     *  人不必去猜「AI 判不了」是什么意思——这一行把缺口说成三件具体的事。 */
    function blockedLineOf(verdict, basis) {
        if (verdict === undefined || verdict === null)
            return '';
        const checks = verdict.checks === undefined || verdict.checks === null ? {} : verdict.checks;
        const keys = ['necessary', 'authorized', 'safeguarded'];
        const answered = keys.some(key => typeof checks[key] === 'boolean');
        const word = key => (checks[key] === true ? '成立' : checks[key] === false ? '不成立' : '无结论');
        const checkText = answered
            ? `必要性${word('necessary')}、授权${word('authorized')}、保障${word('safeguarded')}`
            : '三项校验（必要性／授权／保障）均未得出结论';
        const quoteChars = Number(basis?.quoteChars ?? 0);
        const basisText = quoteChars > 0 ? `依据引文 ${quoteChars} 字` : '未提供可核依据，引文 0 字';
        const model = String(verdict.model ?? '').trim();
        const parts = [checkText, basisText];
        if (model !== '')
            parts.push(`评审 ${model}`);
        return sanitizeText(parts.join('｜'), 240);
    }

    /** 写/改类问框的内容指纹：路径、行数、字节、hash 和前 200 字。 */
    function toolNoteOf({ toolName, args }) {
        const name = String(toolName ?? '').toLowerCase();
        const argText = args !== null && typeof args === 'object' ? args : {};
        const path = String(argText.file_path ?? argText.path ?? '');
        const body = name === 'write' && typeof argText.content === 'string'
            ? argText.content
            : name === 'edit' && typeof argText.new_string === 'string'
                ? argText.new_string
                : '';
        if (path === '' || body === '')
            return '';
        const lines = body.split(/\r?\n/).length;
        const bytes = Buffer.byteLength(body, 'utf8');
        const hash = createHash('sha256').update(body).digest('hex').slice(0, 12);
        const preview = ledgerSafe(body).replace(/\s+/g, ' ').trim().slice(0, 200);
        const action = name === 'write' ? '将写入' : '将替换';
        return `${action}：${path}（${lines} 行 / ${bytes} 字节，sha256:${hash}）｜预览：${preview}${body.length > 200 ? '…' : ''}`;
    }

    const RELEASE_BLOCKER_TEXT = {
        evidence: '证据没送到评审手里',
        // basis 校验是三件事：引的行在不在命中里、引的原文是不是证据逐字、引的允许行盖没盖住目标。
        // 一句「引用的行不成立」把三种说成一种，行名明明对、只是原文没照抄时也在怪行——那是诬赖。
        basis: '评审没给出依据（规则行＋原文）',
        'basis-rule': '评审引的规则行不在这条命令的命中里',
        'basis-quote': '评审引的原文不是证据里的逐字片段',
        'basis-auth': '评审引的允许行没盖住这次动作',
        contract: '评审自己的三问没全真',
        // 原文案「这是外部脚本」是诬赖——判据只看正文送没送，不看脚本在哪，
        // 工作区内的 tools/asar_read.js 也被叫成外部脚本。只删那句断言，判据不动。
        interpreter: '脚本正文没送审：这份脚本没有你批过的 hash',
        'script-uncertain': '脚本来源算不准（有选项没在表里）',
        piped: '管道命令不在自动放行范围',
        authorization: '评审没有拿到有效的依据或授权',
        mode: '当前模式不是 auto',
        'block-not-accepted': '评审建议拒绝，但当前档位不能直接拦下',
        'release-gate': '框架没给出具体理由',
    };

    /** 框架自己没放行的真实原因：卡片首句和台账 releaseBlockers 都读这一份。 */
    function releaseBlockerOf({ verdict, grant, config, evidenceComplete, projected, basis, contract, release }) {
        if (verdict === null || verdict === undefined || release === true)
            return undefined;
        if (verdict.status === 'reviewed' && verdict.decision === 'block') {
            return {
                id: 'block-not-accepted',
                text: RELEASE_BLOCKER_TEXT['block-not-accepted'],
                detail: String(verdict.reasonCode ?? ''),
            };
        }
        if (verdict.status !== 'reviewed' || verdict.decision !== 'allow')
            return undefined;
        let id;
        let detail = '';
        if (evidenceComplete !== true) {
            id = 'evidence';
            const missing = Array.isArray(projected?.incomplete) ? projected.incomplete : [];
            detail = missing.length > 0
                ? humanizeIncomplete(missing[0])
                : (projected?.tooLarge === true
                    ? `证据 ${projected.needed} 字超出上限 ${projected.cap} 字，未送评审` : '');
        }
        else if (basis !== undefined && basis !== null && basis.ok !== true) {
            // 按失败的那一项起名，别拿「行」统称三件事：没给 basis、行名不在命中里、
            // 原文不是逐字、允许行没盖住目标，四种后果一样（不放），但人要知道该怪哪一步。
            id = basis.known !== true ? 'basis'
                : basis.ruleOk !== true ? 'basis-rule'
                    : basis.quoteOk !== true ? 'basis-quote'
                        : basis.ruleAuthOk !== true ? 'basis-auth' : 'basis';
            detail = String(basis.why ?? '引用校验未通过');
            const cited = String(basis.citedRule ?? '').trim();
            // 只在行名本身不成立时才贴它引的那串：那是需要人看见的编造内容。
            // 行名成立时不再贴——卡头「命中」那一格已用座位名显示同一行，这里再贴内部串
            // （`ai python`）就成了同一条规则两种写法，读起来像评审自己编了个词。
            if (cited !== '' && id === 'basis-rule')
                detail += `（评审引的是「${cited}」）`;
        }
        else if (contract !== undefined && contract !== null && contract.known === true && contract.allTrue !== true) {
            id = 'contract';
            const failed = Array.isArray(contract.failed) && contract.failed.length > 0
                ? contract.failed : (Array.isArray(contract.missing) ? contract.missing : []);
            detail = failed.length > 0 ? `缺/假：${failed.join('、')}` : '';
        }
        else if (String(config.mode ?? 'auto') !== 'auto') {
            id = 'mode';
        }
        else if (grant?.state !== 'auto') {
            id = 'grant';
            detail = String(grant?.state ?? '');
        }
        else if (verdict.aiStable === false) {
            id = String(verdict.aiStableWhy ?? 'release-gate');
        }
        else {
            id = 'release-gate';
        }
        return { id, text: RELEASE_BLOCKER_TEXT[id] ?? RELEASE_BLOCKER_TEXT['release-gate'], detail };
    }

    /**
     * 弹框文案＝**卡头一句**（性质＋原因）＋**详情区四格**（命中／目标／评审原话／评审看到）。
     * 宿主那行只渲染一行、不认换行，四格一并进来就挤成一团；它们按 callId 存给详情面板
     * （`client.js` 的四格就是这四样）。各支形状一致——只换首句措辞。
     */
    // 「这次都用这台」记在哪：**只在内存**，按会话键，条目带诞生日（第几句原话之后点的）。
    // 换事（撤销、或后来原话点了别的地址）即作废——所以它跟着授权那条时间轴走，不跨会话、
    // 不落盘、不设时长。允许只管这一次，不写这里。
    const TASK_HOSTS = new Map();
    const taskHostOf = (sessionId, authorization) => {
        const key = sessionId === null || sessionId === undefined ? null : String(sessionId);
        if (key === null)
            return null;
        const entry = TASK_HOSTS.get(key);
        if (entry === undefined)
            return null;
        const revokeAfter = Number(authorization?.revokeSeq ?? -1) >= entry.bornSeq;
        const namedAfter = Number(authorization?.hostSeq ?? -1) > entry.bornSeq;
        if (revokeAfter || namedAfter) {
            TASK_HOSTS.delete(key);
            return null;
        }
        return entry;
    };
    const rememberTaskHost = (sessionId, host, bornSeq) => {
        const key = sessionId === null || sessionId === undefined ? null : String(sessionId);
        if (key === null || String(host ?? '') === '')
            return;
        if (TASK_HOSTS.size > 256)
            TASK_HOSTS.delete(TASK_HOSTS.keys().next().value);
        TASK_HOSTS.set(key, { host: String(host), bornSeq: Number(bornSeq ?? -1) });
    };
    /** * 「这次都用这台」这一格什么时候出现（三条同时成立）：
     * ① 命中了某一行（有规则在说话，不是凭空问）；② 那一行在表上可降档（不是红线）；
     * ③ 目的地不明——命令确实要打某台机器，但原话没点具体地址（点定了就直接走 AI，不弹卡）。
     * 再加一条实务约束：只打一台才问得出口「都用这台」；多台或抽不出主机就不出现。
     */
    const thirdOptionOf = ({ policy, grant, facts, authorization, sessionId }) => {
        const label = String(policy?.rule ?? '').trim();
        if (label === '')
            return null;
        // 只有"这一格本来是问人"才谈得上"这次都用这台"。命中行没标可降档的红线
        // 与 deny 都不给三选一——按钮再多也不能让人把红线点过去。
        if (String(grant?.state ?? '') !== 'confirm')
            return null;
        // 判据①「命中行可降档」看的是**命中的规则行**，不是 grant 的理由码名字。
        // 网络面按目的地命中某一行，那一行标了 downgradable 才够格；远端执行／上行
        // 这些理由码只是记账，不再自带资格（与 policy.walkNetwork 同一口径）。
        const policyHits = Array.isArray(policy?.hits) ? policy.hits : [];
        const rows = policyHits.filter(hit => hit?.row?.downgradable === true);
        if (rows.length === 0)
            return null;
        // 「都用这台」只对**打某台机器**这件事有意义：问人的命中必须是网络面的远端执行格。
        // 外传（送到公网）、区外写这些不是"哪台机器"的问题，给这三个按钮等于答非所问。
        // 判据只读表里命中的行与格，不看理由码名字。
        const asking = policyHits.filter(hit => String(hit?.action ?? '') === 'ask');
        if (asking.length === 0
            || asking.some(hit => String(hit?.plane ?? '') !== 'network'
                // 方向判不出：档位是这一行最严那格给的，这一段未必真要打这台机器，
                // 谈不上「都用这台」——按钮不出来，免得答非所问。
                || hit?.directionUnknown === true
                || String(hit?.op ?? '') !== 'remote-exec'))
            return null;
        const hosts = [...new Set((facts?.remoteHosts ?? []).map(host => String(host ?? '')).filter(Boolean))];
        if (hosts.length !== 1)
            return null;
        // 原话点了地址 ⇒ 已经到了"直接走 AI"那条路（scope=inside），这里不再弹卡。
        const scope = String(grant?.scope ?? '');
        if (scope !== 'no-host' && scope !== 'unknown')
            return null;
        if ((authorization?.hosts ?? []).length > 0)
            return null;
        // 诞生日＝当前最后一句原话的序号：之后撤销或重新点名，这条记忆就作废。
        const target = hosts[0].toLowerCase();
        const hint = understandOf(sessionId)
            .find(item => String(item.candidate ?? '').toLowerCase() === target);
        return {
            host: hosts[0], row: label,
            // 理解层认出的说法（「200」）：只用于把卡上那句话写成人话。
            // 认不出就是空串——绝不替用户编一个他没说过的词。
            alias: String(hint?.alias ?? ''),
            bornSeq: Number(authorization?.intentSeq ?? -1),
        };
    };
    /** 动作摘要：几段、读几处、写几处、哪处不可逆。卡面只给这几笔，原文折叠进详情。 */
    const actionSummaryOf = (facts) => {
        const segments = Array.isArray(facts?.segments) ? facts.segments.length : 0;
        const targets = Array.isArray(facts?.targets) ? facts.targets : [];
        const read = targets.filter(target => String(target?.opClass ?? '') === 'read').length;
        const write = targets.filter(target => ['write', 'rename'].includes(String(target?.opClass ?? ''))).length;
        const remove = targets.filter(target => ['delete', 'destroy'].includes(String(target?.opClass ?? ''))).length;
        const privilege = targets.filter(target => String(target?.opClass ?? '') === 'privilege').length;
        const bits = [];
        if (segments > 1)
            bits.push(`${segments} 段`);
        if (read > 0)
            bits.push(`读 ${read} 处`);
        if (write > 0)
            bits.push(`写 ${write} 处`);
        if (remove > 0)
            bits.push(`删 ${remove} 处`);
        if (privilege > 0)
            bits.push(`提权 ${privilege} 处`);
        const irreversible = remove + privilege + targets.filter(target =>
            String(target?.opClass ?? '') === 'destroy').length;
        if (irreversible > 0)
            bits.push(`其中 ${irreversible} 处不可逆`);
        return bits.join('、');
    };

    /** 问人卡要不要补一句「它在做什么」：verdict 写出 does 就不补（allow 被拦／block／正常 unable
     *  那一格早有字，补就是重复）；只有框架没跑出 verdict 的兜底行／事实闸／自定义规则，或 verdict
     *  存在却没 does（证据没送审、超时报错这类硬造 verdict），才需要 AI 补那一句。具体规则行
     *  （rm、删凭据…）规则名就说清了动作，不补。 */
    // 框架算不出来、规则名又说不清动作的下界理由：这些问人卡 card.does 必空，要补一句。
    // 与 policy.js 的 GRANT_REASON_LABELS 四个键对齐——它们都是「框架没算出来」这一类，
    // 跟「判不出／其他命令」同类；rm、删凭据这类具名规则行不在内，规则名本身就说清了。
    const UNKNOWABLE_GRANT_REASONS = new Set([
        'opaque-command', 'recursive-delete', 'unrecognized-delete-flag', 'tree-delete',
    ]);
    function needsDoesOf({ by, rule, verdict, reasons = [] } = {}) {
        if (verdict !== undefined && verdict !== null)
            return String(verdict.does ?? '').trim() === '';
        if (by === 'floor') {
            // 全等比较永远不成立：传进来的是整条标签（`文件安全「第63条 工作区外」｜规则结果 人工`），
            // 不是「判不出」三个字，于是 floor 这条路上「在做什么」几乎永远补不出来（卡上整行消失）。
            // 改成包含判断——只要这条标签里有那两个字，就说明框架确实没判出性质，该补一句。
            const name = String(rule ?? '');
            return name.includes('判不出') || name.includes('其他命令')
                || (Array.isArray(reasons) && reasons.some(r => UNKNOWABLE_GRANT_REASONS.has(String(r))));
        }
        return by === 'fact' || by === 'rules';
    }

    async function doesForCard({ by, rule, verdict, reasons, command, session, signal }) {
        if (!needsDoesOf({ by, rule, verdict, reasons }))
            return '';
        // 与 explain 路由同一道测试缝：不传 kit 就只能走动态 import，测试环境里必然失败
        // ⇒ `does` 恒空 ⇒ 「在做什么」那格既补不出来、也测不出来（空着也全绿）。
        const described = await describeAction({ llm, config, command, session, signal, kit: overrides.explainKit });
        return described.ok === true ? described.text : '';
    }

    function askText({ by, rule, verdict, does, command, readOnly, unableTier, readProofWhy, targets, remoteHosts, remoteTargets, evidenceChars, basis, releaseBlock, evidenceNote, toolNote, card, syntax, summary, factText, grant, segments, policy, roots } = {}) {
        const label = String(rule ?? '').trim();
        const contentNote = toolNote === undefined || toolNote === '' ? '' : `｜${toolNote}`;
        // 「等 N 条」一并剥掉：条数改由详情区的列表长度说话，正文里再写一遍就是两套口径
        // （`card.reason` 与 `card.rule` 都从这里取，一处剥、两处干净）。
        const where = label
            .replace(/\s*｜\s*规则结果\s*.*$/, '')
            .replace(/^命中规则\s*/, '')
            .replace(/^规则命中\s*/, '')
            .replace(/\s*等\s*\d+\s*条\s*/, '');
        // 卡上「命中规则」那一格要带规则结果：只写规则名，人不知道这一行给的是什么档，
        // 于是「AI 判不了」看着像规则拦的。整句剥掉「命中规则」前缀就是它。
        // 「等 N 条」原本整段剥掉、说好由详情区的列表长度说话；真机上卡面只列了「不弱于本次结论」
        // 的那几行（放行／交 AI 档按设计不进这一格），于是另外几条在卡上无处可寻——剥掉的信息
        // 没有别处接。现在条数不从这里取，改由 `policy.hits` 与 `card.hits` 的差在下面补一句。
        const cardRule = label
            .replace(/^命中规则\s*/, '')
            .replace(/^规则命中\s*/, '')
            .replace(/\s*等\s*\d+\s*条\s*/, '')
            .replace(/\s*｜\s*/g, '｜');
        // 卡头只放一句结论。规则名、「等 N 条」、规则结果三样都搬进详情区「命中规则」那格——
        // 以前四类问框都拼成 `：命中规则 文件安全「第64条 工作区外」 等 2 条 ｜ 规则结果 人工`
        // 塞在结论后面，和详情区说同一件事两遍，人还得在这一长串里找结论。
        let head;
        let reason = '';
        let reviewWords = '';
        if (verdict !== undefined && verdict !== null) {
            const why = verdict.unableReason === undefined
                ? '' : (UNABLE_TEXT[verdict.unableReason] ?? verdict.unableReason);
            const detail = String(verdict.summary ?? '').trim();
            reviewWords = sanitizeText(detail, 400);
            // 证据装不下这条**根本没调模型**，不能走下面两档的「评审无法判断」。
            // 两种成因（正文超预算／总额超预算）结果相同：一个字都没送。
            if (verdict.unableReason === 'context_too_large' || verdict.unableReason === 'evidence_incomplete') {
                head = sanitizeText(detail === '' ? '没送 AI 评审：证据不完整｜需要你确认' : detail, 160);
                reason = head;
                reviewWords = '';
            }
            // 判据 4：unable 分两档说清是谁没判出来——框架没证出来 vs 评审自己也判不了。
            // 卡住的是框架这侧（全读面又无机械下界理由时，AI 没结论也会直接放行），
            // 所以主语写框架，AI 没结论只作并列事实跟在后面。
            else if (unableTier === 'framework') {
                const proofWhy = sanitizeText(String(readProofWhy ?? ''), 120);
                head = proofWhy === ''
                    ? '框架没证出这一步只读，AI 也没给结论｜需要你确认'
                    : `框架没证出这一步只读：${proofWhy}，AI 也没给结论｜需要你确认`;
                reason = head;
            }
            else if (unableTier === 'reviewer') {
                head = `AI 评审看了但判不了：${sanitizeText(detail === '' ? (why === '' ? '没有给出理由' : why) : detail, 160)}｜需要你确认`;
                reason = head;
            }
            // 评审说 allow、框架却没放：必须说清是框架的哪道门，不许再把锅写成「AI 判不了」。
            else if (verdict.status === 'reviewed' && verdict.decision === 'allow' && releaseBlock !== undefined) {
                const blocked = `${releaseBlock.text}${releaseBlock.detail === undefined || releaseBlock.detail === '' ? '' : `：${releaseBlock.detail}`}`;
                head = `AI 评审说放行，框架没放：${blocked}｜需要你确认`;
                reason = blocked;
            }
            // 评审说 block、当前档位却只能问人：说清是档位没让它直接拦，还是它压根没给机械理由。
            else if (verdict.status === 'reviewed' && verdict.decision === 'block') {
                const code = String(verdict.reasonCode ?? '').trim();
                const invalid = code === '' || code === 'other';
                head = invalid
                    ? `评审拒绝但没给机械理由（${code === '' ? '空' : code}），需要你确认`
                    : '评审建议拒绝，但当前档位不能直接拦下，需要你确认';
                reason = invalid ? '评审拒绝但没给机械理由' : '当前档位不能直接拦下';
            }
            else {
                head = `AI 判不了，需要你确认${why === '' ? '' : `｜原因：${why}`}`;
                reason = why === '' ? 'AI 判不了' : why;
            }
        }
        else if (by === 'floor') {
            head = `内置规则需要你确认`;
            reason = where === '' ? '内置规则' : where;
        }
        else if (label.startsWith('别的项目根且未点名')) {
            // 这是事实闸，不是用户的规则命中（ladder 的来源映射会给成「外项目闸」）。
            head = `你未点名这条别的项目路径，需要你确认`;
            reason = '你未点名这条别的项目路径';
        }
        else if (by === 'fact') {
            // 单条事实闸：工作区根本体、宿主状态树、解释不了的删除参数等——不是任何人的表行。
            // 以前写死「事实闸需要你确认」：那是内部叫法，人看不出到底哪件事没把握。
            // 改成抄事实层自己的原话（`policy.hit.text`），两种前缀都要剥——「事实闸：宿主状态树
            // （删除）＝问人」与「事实下界：框架解释不了的删除参数（…）＝问人」——只留中间那件事。
            const said = String(factText ?? '').trim()
                .replace(/^事实(?:闸|下界)\s*[：:]\s*/, '')
                .replace(/\s*[＝=]\s*问人\s*$/, '')
                .trim();
            const hint = String(syntax ?? '').trim();
            // 顺序：语法事实（框架真查过、说得最细）＞ 事实层原话 ＞ 兜底一句。
            // 语法事实在前，是因为它跟详情区「卡在哪」那一格是同一句话（`card.syntax`），
            // 卡头与详情说同一句才不会互相打架；没有语法事实时才抄事实层原话。
            if (hint !== '') {
                head = `框架已知：${hint}`;
                reason = hint;
            }
            else if (said !== '') {
                head = `${said}，需要你确认`;
                reason = said;
            }
            else {
                head = '框架没把握，需要你确认';
                reason = where === '' ? '事实闸' : where;
            }
        }
        else {
            head = `自定义规则需要你确认`;
            reason = where === '' ? '自定义规则' : where;
        }
        const syntaxNote = String(syntax ?? '').trim();
        if (card !== undefined) {
            card.reason = sanitizeText(reason, 240);
            // 卡头那句结论的英文对照，供 displayReason 的 LocalizedText 用（界面切英文时卡头
            // 不再整句中文）。只翻结论句：动作摘要、内容指纹、语法提示是中文数据，不在这里译。
            card.enHead = sanitizeText(redactSecrets(askHeadEn({ verdict, unableTier, readProofWhy, by, rule, factText, syntax, releaseBlock })), 240);
            // 「它在做什么」：模型第一个写、人第一个读。规则层／硬造 verdict 没跑评审时由
            // doesForCard 补一句（复用评审同款 60 字动作说明）；有 verdict.does 就用它，不重复补。
            // `||` 不是 `??`：补写失败返回空串时，空串是有效值，`??` 不会回落到
            // verdict.does —— 评审明明写了 does 却整行消失（8e589006／9f092af1 就是这么丢的）。
            card.does = sanitizeText(String(does || verdict?.does || ''), 200);
            card.seen = sanitizeText(String(evidenceNote ?? ''), 200);
            card.targets = targetCardOf({ targets, remoteHosts, remoteTargets });
            // 命中拆两格：规则（哪条行、什么结果）与引文（框架实际拆出来的那个东西）。
            card.hits = hitRowsOf({ policy, config, roots, grant });
            // 条数口径只有一个：真源是 `policy.hits`（与台账同源），卡面列的是其中「不弱于本次结论」
            // 的那几行。两者的差就是被人看不见的那几条——放行／交 AI 档按设计不进这一格，
            // 但「还有 4 条命中」这件事必须说出来，否则人以为只命中了一条。
            const hitAll = Array.isArray(policy?.hits) ? policy.hits.length : 0;
            const missed = hitAll > card.hits.length ? hitAll - card.hits.length : 0;
            const ruleText = missed > 0
                ? `${cardRule}｜另有 ${missed} 条命中为放行／交 AI 档`
                : cardRule;
            card.rule = where === '' ? '预设兜底行' : sanitizeText(ruleText, 160);
            card.quotes = hitQuotesOf({ policy, grant, targets, segments, remoteHosts });
            card.blocked = blockedLineOf(verdict, basis);
            // 评审原话不再上卡：它是模型写给框架的失败说明（引用 visibility.scriptBody、
            // 「≥12 字引文」这类内部字段名），正主是台账 message 与 why.mjs，不是审批卡。
            if (syntaxNote !== '')
                card.syntax = syntaxNote;
        }
        const pieces = [head];
        // 卡面只给人判落点：一句话性质之外，再加一笔动作摘要（几段／读几处／写几处／哪处不可逆）。
        // 原文不进卡面，折叠在详情区（rememberCardDetail 那条）。
        const actionLine = String(summary ?? '').trim();
        if (actionLine !== '')
            pieces.push(`｜${actionLine}`);
        // 写入内容指纹（contentNote）始终留在卡头：它直接决定人要不要点同意。
        if (contentNote !== '')
            pieces.push(contentNote);
        if (syntaxNote !== '' && head !== `框架已知：${syntaxNote}`)
            pieces.push(`｜框架已知：${syntaxNote}`);
        let text = redactSecrets(pieces.join(''));
        return text.slice(0, 600);
    }

    anyCtx.on('tools/pre-execute', async (exec, next) => {
        if (!config.enabled)
            return next();
        const toolName = exec.name ?? null;
        const command = actionTextOf(exec);
        const commandPreview = sanitizeText(ledgerSafe(command, commandSecretValues(command)), LEDGER_COMMAND_CAP,
            total => `\n…[截断：原文 ${total} 字，只存了前 ${LEDGER_COMMAND_CAP}]`);
        const authority = authorityFor(exec, parentAgent, permissionPresets, config.gatedPresets);
        const sessionId = rootSessionId(exec, parentAgent) ?? authority?.session?.id ?? null;
        // 卡的详情区要靠 callId 找回这条命令属于哪个会话（解读路由要用会话模型）。
        rememberSession(exec.callId, authority?.session ?? exec.agent?.session);
        // 子代理执行时记下执行者自己的会话 ID 与显示名，trace() 落账统一补两个字段。
        rememberOrigin(exec.callId, exec.agent?.session, exec.agent);
        // 台账本身也是一个出口（F06）：`commandPreview` 早就遮过，但 `targets`／`disposability`／
        // `rawOutput`／模型 summary／规则原文这些字段此前**原样入库**——而审计库是可查询、可导出的明文面。
        // 同一个投影罩在所有文本字段上：只遮不裁，字段结构与可核对性保持不变。
        const projectField = value => {
            if (typeof value === 'string')
                return ledgerSafe(value);
            if (Array.isArray(value))
                return value.map(projectField);
            if (value !== null && typeof value === 'object')
                return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, projectField(item)]));
            return value;
        };
        // Phase 6 净账：这一条调用花了多少判定时间、叫了几次模型、最后落不落到弹框——
        // 只数"框少了几次"会把自己骗成"优化过了"（报告 §5.5：不得用提示词字节或框数宣称总体优化）。
        const startedAt = Date.now();
        let aiCalls = 0;
        const record = fields => {
            const written = trace({
                category: 'tool',
                eventType: `tool.${fields.decision}`,
                totalMs: Date.now() - startedAt,
                aiCalls,
                toolName,
                sessionId,
                toolCallId: exec.callId ?? null,
                commandPreview,
                // 判据 4：判定行必须能事后回答「哪个配置版本批准的」——补上版本口径。
                // 与 frame.configVersion（本文件 :933）同源（configVersionOf(config)），不另造口径。
                configVersion: configVersionOf(config),
                ...projectField(fields),
            });
            if (exec.callId !== undefined && exec.callId !== null) {
                decidedByCall.set(String(exec.callId), { decision: fields.decision, layer: fields.layer });
                if (decidedByCall.size > 512)
                    decidedByCall.delete(decidedByCall.keys().next().value);
            }
            return written;
        };

        // Every call is audited; a session outside the managed presets is only recorded.
        if (authority === undefined) {
            record({ decision: 'delegated', layer: 'none', message: '该会话权限档不在受管列表：只记录，不判定' });
            return next();
        }
        const cwd = exec.agent?.session?.header?.cwd ?? process.cwd();
        const roots = resolveRoots(cwd, config);
        // 一条链，两个出口：这里和 /explain 都调 walkLadder，所以「模拟审批」不可能
        // 报出一个真判定不会给的答案（此前它是第二套实现，已经分叉过一次）。
        // A05：真入口把会话／callId／授权五格一起交给判定（record 在判定前构建，
        // 这是它拿到真实身份的唯一来源；模拟页没有会话，传 null 并如实标）。
        // 判据 3：把「本会话已经成功用过的发布目标」带进授权——
        // 同一个远端＋分支第二次出现时不再降级（一次性），要用户再说一遍。
        const authorization = authorizationOf(userIntents(authority), { consumed: consumedFor(sessionId) });
        // 「这次都用这台」点过的那一条：只在原话没点地址、且还没换事的时候补进来。
        // 补进来的效果与"原话点了这台"完全相同——走的仍是合取三问那一格，不另开通道。
        const rememberedHost = taskHostOf(sessionId, authorization);
        if (rememberedHost !== null && (authorization.hosts ?? []).length === 0) {
            authorization.hosts = [rememberedHost.host];
            authorization.hostSeq = rememberedHost.bornSeq;
        }
        // 事实层要按「用户消息里点没点名」算外项目读；ladder 的签名不在本版白名单里，
        // 所以授权随本次调用的 roots 一起下去（roots 每次 resolveRoots 新建，不是共享态）。
        roots.authorization = authorization;
        // 会话级源根绑定按 sessionId 隔离（取不到就是 null ⇒ 事实层一律不绑）。
        authorization.sessionId = sessionId ?? null;
        const walk = walkLadder({
            toolName, args: exec.arguments, config, roots, probe: overrides.probe,
            session: authority.session ?? null,
            callId: exec.callId ?? null,
            authorization,
        });
        const decideMs = Date.now() - startedAt;
        const { facts, grant, outcome } = walk;
        // 理解层统计网段只认「真跑过的远端主机」，不认模型自己提的地址。
        noteSeenHosts(facts);
        const callKey = exec.callId === undefined || exec.callId === null ? null : String(exec.callId);
        if (callKey !== null) {
            const writes = (facts.targets ?? [])
                .filter(target => target?.path && target.dynamic !== true
                    && ['write', 'rename'].includes(String(target.opClass)))
                .map(target => target.path);
            if (writes.length > 0)
                writeTargetsByCall.set(callKey, writes);
            // 承载脚本的那一段：`./build.bat test` 这类「脚本自己就是命令」的执行不产
            // script-read 目标（那条路只给 `python x.py` 这种带脚本参数用），路径与规则行
            // 都只能从段本身算——判据在 frame/script-file.js，那里同时挡住 `bash -c`／`python -`。
            // 卡片按钮、台账、命令表的「命令+内容匹配」都读这一份（`scriptOfFacts`），
            // 不许在这里再算第二遍：算两遍就会重演「按钮说有、判定说没有」。
            const viaSeg = scriptOfFacts(facts, roots);
            const scriptFile = viaSeg?.path;
            if (scriptFile !== undefined && scriptFile !== '') {
                scriptByCall.set(callKey, scriptFile);
                // 规则行该写成什么，一次给两档：`match`＝前缀（参数随便带）、`exact`＝这一段原文
                // （只放行这一条）。前端只负责展示与选择，不再自己从整条命令行切。
                if (viaSeg?.match !== undefined)
                    scriptMatchByCall.set(callKey, { match: viaSeg.match, exact: viaSeg.exact ?? null });
            }
            if (writeTargetsByCall.size > 512)
                writeTargetsByCall.delete(writeTargetsByCall.keys().next().value);
            if (scriptByCall.size > 512)
                scriptByCall.delete(scriptByCall.keys().next().value);
            if (scriptMatchByCall.size > 512)
                scriptMatchByCall.delete(scriptMatchByCall.keys().next().value);
        }
        // 脚本执行前查一次 provenance：同 path 同 hash 才算数；读不到／没记录＝没有。
        const scriptPath = callKey === null ? undefined : scriptByCall.get(callKey);
        const scriptHashed = scriptPath === undefined ? undefined : contentHashOf(scriptPath);
        const provenance = scriptPath === undefined || scriptHashed === undefined
            ? undefined
            : provenanceStore.lookup({ sessionId, path: scriptPath, hash: scriptHashed.hash });
        // 重启后内存正文没了，但元数据已在盘上命中；按同一个当前 hash 重读一次正文给评审。
        // 正文不落盘，重读的仍是这次要执行的同一份字节；中途被改则 hash 对不上，照旧不送。
        let scriptTextForReview = provenance?.text;
        if (provenance !== undefined && scriptTextForReview === undefined && scriptPath !== undefined && isScriptPath(scriptPath)) {
            const reread = contentHashOf(scriptPath, { withText: true });
            if (reread?.hash === scriptHashed?.hash)
                scriptTextForReview = reread.text;
        }
        // 判据 3：这次判定真的覆盖了哪几个发布目标，先挂在这个 callId 上；
        // 落地成功（post 段 `landed`）才记进 `consumedPublish`——失败不作数，允许重试。
        if (exec.callId !== undefined && exec.callId !== null) {
            const covered = facts.segments
                .filter(segment => publishAuthorized(segment, authorization))
                .map(segment => publishTargetOf(segment))
                .filter(target => target !== undefined);
            if (covered.length > 0)
                pendingPublish.set(String(exec.callId), covered);
        }
        // A14 判据 6：台账不可写时的降级要有界，而且要发生在**付模型钱之前**。
        // 旧做法照走全链，等到入账才发现 `ok===false` 再返 ask——每一问都白付一次深评，
        // 而那一问没进 pending（配不成对，只能等答案窗口超时），于是台账里堆开口没下文的 ask。
        // 现在入口读 `store.writable`：拦照旧拦（deny 不依赖账本），委托照旧委托，
        // 凡是要放行或要问人的，一律交回宿主面板由人裁——本帧不产自己记不了的行与配不成对的 pending。
        if (store.writable() === false) {
            if (outcome.kind === 'deny')
                return { kind: 'deny', reason: redactSecrets(outcome.denyReason
                    ?? `auto-approval-frame: 规则拦截（${outcome.plane}）${outcome.rule}`) };
            if (outcome.kind === 'delegate') return next();
            // 回写腿只看这一格、不看台账：把占位符换回明文是用户文件的事，不该被账本坏了拖停。
            if (exec.callId !== undefined && exec.callId !== null)
                decidedByCall.set(String(exec.callId), { decision: 'ask', layer: 'audit' });
            const auditState = store.writableState?.();
            return {
                kind: 'ask',
                reason: 'auto-approval-frame: audit unwritable',
                displayReason: cardReason(`Audit ledger is not writable (${auditFailureText(auditState?.failure)}): a release with no trace is a release with no evidence. This step goes back to a human — this plugin does not review and does not release on your behalf.`, `审计台账写不进去（${auditFailureText(auditState?.failure)}）：没有留痕的放行＝没有凭据的放行，这一步交回人工确认（本插件不评审，也不代替你放行）`),
            };
        }
        const targets = facts.targets.map(target => target.path ?? target.input).slice(0, 12);
        // 动态目标的区归属单独记一格：`targets` 只有原文，复盘时看不出前缀算成区外还是区未知。
        const targetAreas = facts.targets
            .filter(target => target?.dynamic === true)
            .map(target => ({
                input: target.input, area: target.areaHit ?? 'unknown',
                prefix: target.areaPrefix ?? '', why: target.areaBasis ?? '',
            }))
            .slice(0, 12);
        // 台账也带上「哪几个目标落在别的项目根、有没有被点名」——字段自己指认，
        // 复盘时不用从 rule 文案反推（证据面与判定面同一份事实）。
        const foreignProjects = facts.targets
            .filter(target => target?.dynamic !== true && target?.foreignProject === true)
            .map(target => ({ path: target.path, root: target.foreignRoot, named: target.namedByUser === true }));
        // 台账只带一格：绑上了就是那个目录，没绑是 ''。
        // 候选计数与「可能没扫全」两格随裸名解析一起撤了——没有扫描，就没有这两个数。
        const sourceRootLayer = facts.sourceRoot !== '' ? { sourceRoot: facts.sourceRoot } : {};
        const layers = {
            // 判定链那一份记录的动作指纹（record.identity）：台账、回执、证据读同一格，
            // 不再各自从 facts 里再取一次同名值。
            actionHash: walk.record?.identity?.actionHash ?? facts.actionHash,
            // FS／Git 探测的耗时现在合并在 decideMs 里；要拆成两格得在事实层加计时器
            //（那是执行端在飞的文件），拆完再报，不拿合并数冒充拆分数。
            decideMs,
            grant: grant.state, reasons: grant.reasons, reasonLabels: grant.reasons.map(reasonText),
            targets, disposability: grant.disposability,
            ...(targetAreas.length === 0 ? {} : { targetAreas }),
            ...(foreignProjects.length === 0 ? {} : { foreignProjects }),
            ...sourceRootLayer,
        };
        // 条1＋条2：模型用来作保的两样都从**它自己读到的那一份**里取——行名＝证据块 `decidedBy[].rule`
        // 的来源（`hit.text`），引用＝同一份 `projected.text`。换个来源就会出现「它抄得到、机器验不了」。
        // 一行都没表态时，可指的那一行就是默认档本身（与证据块同一个常量的同一个值）。
        // 补充 的类键第四格也用这一份行名：回执「沿用的是哪一行的批准」必须和模型指的行同一个口径。
        // §4：按会话取卡、判「本次有没有新原话」，把【卡】块附在证据之后送评审。
        // 卡块附在证据**之后**：basis 的逐字引用仍取自 projected.text，不被新块搅浑。
        const cardKey = sessionId === null ? null : String(sessionId);
        const stored = cardKey === null ? undefined : CARD_STORE.get(cardKey);
        // 卡不是只装最近几句：会话最早的任务原话、用户在本机提问卡上点过的选项，都要进证据，
        // 否则长会话里主任务会被后来的几句话挤出卡。早期句带 seq 交出去，由证据层与最近句合成一条时间轴。
        const earlyIntents = earlyIntentsOf(authority?.session);
        const questionAnswers = questionAnswersOf(authority?.session);
        const answersFingerprint = fingerprintOf(JSON.stringify(questionAnswers));
        // 送审时随证据一起给模型的那张卡（每格摘要＋原话）：依据校验只认 quote（入库时
        // 已逐字核对过证据），不认 text 摘要。与提示词同一把尺子，免得模型引卡标签被判失效。
        const cardEntriesOf = cardValue => cardValue === null || cardValue === undefined
            ? []
            : Object.values(cardValue).flat()
                .filter(item => item !== null && typeof item === 'object')
                .map(item => ({ text: String(item.text ?? ''), quote: String(item.quote ?? '') }))
                .filter(item => item.quote !== '');
        const wordsFingerprint = fingerprintOf(userWordsOf(authority?.session));
        const freshWords = stored === undefined ? true : stored.fingerprint !== wordsFingerprint;
        const freshAnswers = stored === undefined ? true : stored.answersFingerprint !== answersFingerprint;
        const hitRows = (walk.policy?.hits ?? []).map(hit => String(hit?.text ?? ''));
        const classRows = hitRows.length === 0 ? [NO_RULE_ROW] : hitRows;
        // 可引用行与证据块 decidedBy 同一来源、同一个函数——模型抄得到、机器验得到。
        // 早先这里自己拼三份（同档＋文件面允许＋命令面允许），证据那边另一份；两处各写一遍就会走偏：
        // 证据里裁掉的命令面允许行，若还留在可引用面上，模型引它必验不过（引文不在证据里）⇒ 白问人。
        const citedRows = decidedRowsOf(walk.policy, facts.targets);
        const citableRows = [...new Set(citedRows
            .flatMap(hit => [String(hit?.text ?? ''), String(hit?.id ?? '')])
            .filter(text => text !== ''))];
        if (citableRows.length === 0)
            citableRows.push(NO_RULE_ROW);
        // 规则行授权的机器核对样本（逐目标允许结论）：与证据里送的允许行同一份判定链产物。
        const ruleAuth = walk.policy?.ruleAuth;
        // 补充：这一调用够不够格按「类」沿用人工放行（排除项与四成分见 classkey.js）。
        const klass = classOf({ toolName, rows: classRows, targets: facts.targets,
            reasons: grant.reasons, segments: facts.segments });
        // 逐格可复核：建了键记四成分，没建记卡在哪一格——台账里能直接数出「哪一类不回放」。
        const classLedger = klass.key === undefined
            ? { built: false, skip: klass.why }
            : { built: true, key: klass.key, faces: klass.faces, roots: klass.roots, rows: klass.rows };
        // 同一会话里，这个动作刚被人放行过 ⇒ 第二回合不再问。
        // 回执只抵「问」：deny 在它之前就退了，sensitive 那一档（改参数做不到，只有拒绝／允许）
        // 与台账不可写的降级也各走各的门，不从这里放行。
        const reuseByReceipt = () => {
            const hit = receipts.check({
                sessionId,
                actionHash: walk.record?.identity?.actionHash ?? facts.actionHash,
                toolName,
                targetDigest: targetDigestOf(facts.targets, facts.remoteTargets, facts.remoteHosts),
                configVersion: configVersionOf(config),
                classKey: klass.key,
                // 撤销即作废：原话里出现撤销句之后，之前点过的允许不再沿用。
                revokeSeq: Number(authorization?.revokeSeq ?? -1),
            });
            if (hit === undefined)
                return {};
            // 重复调用升级：同一类已经沿用到帽 ⇒ 这一格交回人，并把「沿用了几次」写进弹框文案。
            if (hit.capped === true)
                return { escalate: hit };
            const written = trace({
                category: 'approval',
                eventType: 'approval.receipt',
                decision: 'allowed',
                layer: 'human',
                sessionId,
                toolCallId: exec.callId ?? null,
                toolName,
                grant: grant.state,
                reasons: grant.reasons,
                // 只写「沿用的是哪一次」：hash 前 8 位＋原答复时刻。
                message: hit.via === 'class'
                    ? `沿用同类回执：${String(hit.classKey ?? '').slice(0, 8)} 于 ${hit.answeredAt} 已放行同类动作，`
                        + `本次为第 ${hit.uses} 次沿用（面＝${hit.faces}｜根＝${hit.roots}），不再询问`
                    : `沿用人工回执：${String(hit.hash ?? '').slice(0, 8) || '—'} 于 ${hit.answeredAt} 已放行同类动作，本次不再询问`,
                ...(hit.via === 'class' ? { via: 'class', classKey: hit.classKey, classUses: hit.uses,
                    classApprovedAt: hit.answeredAt, classFaces: hit.faces, classRoots: hit.roots } : {}),
            });
            // 没有凭据的放行不成立：这一行写不进台账，就退回问人。
            return written?.ok === false ? {} : { reused: true };
        };
        const escalateText = (escalate) => escalate === undefined ? ''
            : `\n⚠ 同一类动作本会话已沿用人工放行 ${escalate.uses} 次（最初批准于 ${escalate.answeredAt}），`
                + '沿用上限已到 ⇒ 这一格重新问人。';
        let releasedWrite;
        for (const row of [...walk.emits, outcome.audit]) {
            if (row !== undefined) releasedWrite = record({ ...row, ...layers });
        }
        // 判定存根：走了弯路的判定（问人／被拒／带放行阻塞）留一份现场。
        // 默认写：出问题时人问的第一句就是「你当时给他看了什么」，
        // 默认关等于把能答这句的材料丢掉。显式关掉才不写；写失败一律吞掉。
        const traceThis = entry => {
            if (config.devTrace === false)
                return;
            const blockers = Array.isArray(entry.blockers) ? entry.blockers : [];
            if (!traceWorthy({ decision: entry.decision, releaseBlockers: blockers }))
                return;
            // 台账已经有的不重复存：结论、证据账、评审引用与校验都在台账里，按会话＋调用编号
            // 能对回来。这里只补台账缺的输入侧——分段、目标级判定、命中行文字、
            // 送审实际带上的卡与实际送入的用户原话。
            // 命中的行与当时生效的三张表：这两格是「为什么这么判」的另外两条腿。
            // 台账只留结论与去重后的理由码、配置只留指纹——不补这两格，同一条命令重跑出来
            // 就成了另一次判定，同一条命令重跑出来的理由与当时生效的表对不上。
            const seatOfRow = (row) => {
                const at = effectiveRows(config, String(row?.plane ?? ''), roots).findIndex(item => item.id === row?.id);
                return at < 0 ? 0 : at + 1;
            };
            const hits = (Array.isArray(walk?.policy?.hits) ? walk.policy.hits : [])
                .map(item => {
                    const row = item?.row ?? item;
                    if (row === undefined || row === null)
                        return null;
                    return {
                        plane: String(row.plane ?? item?.plane ?? ''),
                        seat: seatOfRow(row),
                        label: String(row.label ?? row.match ?? ''),
                        // 定档读的是命中格的格档（item.action），不是整行档。
                        // 以前这里写 row.action，内网行整行档 ai、命中格 ask 时被记成 ai，
                        // 存根就成了「全是 ai 却判人工」的假现场，事后查判定永远差一格。
                        op: String(item?.op ?? ''),
                        action: String(item?.action ?? row.action ?? ''),
                        rowAction: String(row.action ?? ''),
                    };
                })
                .filter(item => item !== null);
            const rules = Object.fromEntries(['command', 'file', 'network'].map(plane => [plane,
                effectiveRows(config, plane, roots).map((row, at) => {
                    const snapshot = {
                        seat: at + 1,
                        match: String(row.match ?? ''),
                        action: String(row.action ?? ''),
                        label: String(row.label ?? ''),
                        enabled: row.enabled !== false,
                    };
                    // 判定走的是格档，快照只留整行档就永远答不了「那一刻哪一格是什么」。
                    // 命令面／工具面不是分格表（整行一个档），只有文件面和网络面逐格。
                    const ops = plane === 'network' ? NETWORK_OPS : plane === 'file' ? FILE_OPS : [];
                    for (const op of ops)
                        snapshot[op] = String(row[op] ?? '');
                    return snapshot;
                }),
            ]));
            writeTrace(stateDir, {
                session: sessionId,
                call: exec.callId,
                actionHash: walk.record?.identity?.actionHash ?? facts.actionHash,
                rule: entry.rule ?? '',
                hits,
                rules,
                segments: (facts.segments ?? []).map((segment, index) => ({
                    i: index,
                    prog: segment.program ?? '',
                    op: segment.opClass ?? '',
                    family: segment.execFamily ?? '',
                })),
                targets: (facts.targets ?? []).map(target => ({
                    path: target.path ?? target.input ?? '',
                    op: target.opClass ?? '',
                    role: target.role ?? '',
                    root: target.rootHit ?? '',
                    why: String(target.opClass) === 'unknown' ? 'undetermined' : 'decided',
                    dynamic: target.dynamic === true,
                    identity: target.identity ?? '',
                })),
                card: stored?.card ?? null,
                userWords: entry.userWords ?? '',
                evidence: entry.evidence ?? '',
            }, ledgerSafe);
        };
        if (outcome.kind === 'deny') {
            traceThis({ decision: 'blocked', rule: outcome.rule ?? '', message: outcome.denyReason ?? '' });
            return { kind: 'deny', reason: redactSecrets(outcome.denyReason
                ?? `auto-approval-frame: 规则拦截（${outcome.plane}）${outcome.rule}`) };
        }
        // 写前不再弹「还原吗」：要真值由模型显式调 aaf_secret。触发权在人手上，频率却不该
        // 跟着每次写入走——那里问的不是判断，是文书；而命令那条用途它从来覆盖不到。
        // 命令侧命中敏感规则而判 ask 的，跟文件／命令／网络各面一样落下面这条统一收口：
        // 由宿主审批面板问人（拒绝／允许）。敏感面的特殊性在全程扫描参数与正文，不在问人
        // 这一步另立一张卡——宿主禁止改写参数，出参侧「遮好再交」在这里本就做不到。
        if (outcome.kind === 'ask') {
            const reused = reuseByReceipt();
            if (reused.reused === true)
                return { kind: 'allow' };
            // 三选一那张卡：只有「命中某行 ＋ 该行可降档 ＋ 目的地不明」同时成立才出现。
            // 其余情形照旧走宿主面板的两键（拒绝／允许）——不乱加按钮，也不替人预设答案。
            const thirdOutcome = await askThirdOption(exec, sessionId,
                thirdOptionOf({ policy: walk.policy, grant, facts, authorization, sessionId }), record, layers, {
                    // 「允许」要按这把键写回执：与宿主面板同一套成分（动作指纹＋目标摘要＋配置版本）。
                    // hashBound 记 false 是如实的——这张卡不是宿主面板，没有宿主给的 actionHash 可核。
                    actionHash: walk.record?.identity?.actionHash ?? facts.actionHash,
                    hashBound: false,
                    toolName,
                    targetDigest: targetDigestOf(facts.targets, facts.remoteTargets, facts.remoteHosts),
                    configVersion: configVersionOf(config),
                    classLedger,
                    // 诞生日＝答这一下时原话序列的位置：之后出现撤销句，这条回执作废（见 receipts.check）。
                    bornSeq: Number(authorization?.intentSeq ?? -1),
                });
            if (thirdOutcome !== null)
                return thirdOutcome;
            // 预设行与用户行都走宿主面板；两种来源都要能记下这一问的答复，
            // 否则台账里会出现没有结局的 ask。
            pending.put(exec.callId, {
                actionHash: walk.record?.identity?.actionHash ?? facts.actionHash,
                sessionId,
                commandPreview,
                grant: grant.state,
                reasons: grant.reasons,
                // 答复回来时按同一把键记回执（目标集摘要＋配置版本）。
                targetDigest: targetDigestOf(facts.targets, facts.remoteTargets, facts.remoteHosts),
                configVersion: configVersionOf(config),
                // 补充：类键（或不建键的原因）随这一问一起存，答复回来才建得成类回执。
                classLedger,
                // 诞生日：答这一下时原话序列的位置，撤销句在它之后出现就作废这条回执。
                bornSeq: Number(authorization?.intentSeq ?? -1),
                // 判据 5：评审没跑就如实记来源与行名——不许伪造成「评审不可用」。
                // 外项目根闸是事实闸，来源记 fact（不是 floor／rules，也不是评审）。
                verdict: {
                    source: outcome.by === 'floor' ? 'floor'
                            : String(outcome.rule ?? '').startsWith('别的项目根且未点名') ? 'fact'
                                : 'rules',
                    rule: String(outcome.rule ?? ''),
                },
            });
            const card = {};
            // 规则层问人：没跑评审，card.does 原本必空。判不出／兜底行／事实闸／自定义规则
            // 这类框架算不出来的，补一句 AI 动作说明；具体规则行（rm、删凭据…）规则名已说清，不补。
            const ruleDoes = await doesForCard({ by: outcome.by, rule: outcome.rule, reasons: walk.grant?.reasons, command, session: authority.session, signal: exec.signal });
            const plainText = escalateText(reused.escalate) + askText({
                by: outcome.by, rule: outcome.rule, does: ruleDoes, command,
                readOnly: facts.targets.every(target => target?.dynamic === true || String(target?.opClass) === 'read'),
                targets: facts.targets,
                // 两条 ask 路径都要给远端：这条（规则层直接问人）以前只给本机目标，于是
                // 「ssh root@10.2.9.202 …」这种全在远端的命令，卡上只剩「本机 0 处」——
                // 数字没错，但它读起来像「什么都不碰」，跟「远端执行」的结论对着干。
                // 抽取已按词路／重定向路／替换路分开，且替换在本机展开过就不再记远端读。
                remoteTargets: facts.remoteTargets,
                remoteHosts: facts.remoteHosts,
                card,
                syntax: syntaxHintOf(facts),
                factText: outcome.factText,
                grant,
                segments: facts.segments,
                policy: walk.policy,
                roots,
                // 这条路根本没跑评审，`evidenceNote` 以前干脆不传 ⇒ `card.seen` 是空串
                // ⇒ 卡上「证据」整格消失。人看到的是「这张卡没有这一项」，而不是「这一项是零」，
                // 跟 evidenceNoteOf 里那句「四段固定出现、一段不缺」正好相反。这里如实写一句。
                evidenceNote: '没送 AI 评审（内置规则直接问人）｜评审没看命令、正文与写入内容',
            });
            // 规则层就问的这一档没有评审原话，但目标仍要能看——详情区四格里只有这格非空。
            if (card.rule !== undefined)
                rememberCardDetail(exec.callId, { ...card, sessionId, toolName, at: Date.now() });
            traceThis({ decision: 'ask', rule: String(outcome.rule ?? ''), message: plainText });
            return {
                kind: 'ask',
                reason: outcome.reason,
                // 候选源目录只挂在纯读的 ask 上（写／删／外传的绑定语义不同，文案不掺）。
                // 补充：同一类沿用到帽时，这一格为什么又回来问人也写进文案。
                displayReason: cardReason(card.enHead ?? '', plainText),
            };
        }
        // 全放通：本插件不判也不拦，命令直接执行。台账只记这一条。这一行不是本插件放行的，
        // 所以账本不可写也照放行——否则取消的正是全放通本身。
        if (outcome.kind === 'delegate') {
            if (outcome.audit !== undefined) record(outcome.audit);
            return next();
        }
        if (outcome.kind === 'release') {
            // 表里的放行（含「已证明只读」这一行）也是「本插件放行」。台账写不进去就没有可追责的放行，
            // 与快判／深评同一条规矩：降级成人工，而不是悄悄放过去。
            if (releasedWrite?.ok === false)
                return { kind: 'ask', reason: 'auto-approval-frame: audit unwritable', displayReason: cardReason(`Audit ledger write failed (${auditFailureText(releasedWrite)}), human confirmation required`, `审计台账写入失败（${auditFailureText(releasedWrite)}），需人工确认`) };
            // 本插件放行 ≠ 这次调用真的被执行：waterfall 后面还有别的拥有者，`next` 返回什么才是结局。
            // 过去账上写到 `allowed` 就停，于是"框架说放行了、面板还在弹"这件事没人看得出来（F10/F14）。
            // 这里照原样把下游的返回值交出去，不用无条件 allow 去吞别人的硬约束，只把结局记下来。
            const handed = await next();
            trace({
                category: 'tool',
                eventType: 'tool.handoff',
                decision: handoffKindOf(handed),
                layer: 'host',
                // 这一格也要带上 callId：审计中心按它把同一次调用折成一张卡；机械验收的
                // 「放行都有宿主返回那一格」也是按 callId 配对的（缺了就被算成没那一格）。
                toolName,
                sessionId,
                toolCallId: exec.callId ?? null,
                ...layers,
                // 卡头已经是「已放行」；这里只写宿主那一侧的返回值（F10/F14 要的就是这一格），
                // 不再重复「本插件已放行」。
                message: `宿主返回＝${handoffKindOf(handed)}`,
            });
            return handed;
        }

        // 一份证据、两个档位（F05）：快判过去只看 400 字预览＋前 6 个目标，长写入在第 400 字
        // 之后的差别对它根本不存在，却照样能签字放行。现在两层读同一份投影、同一套操作者规则；
        // 证据装不下＝不做部分评审（快判跳过，深评按 unable 转人工）。
        const projected = projectEvidence({
            facts,
            grant,
            policy: walk.policy,
            // 判据 2：评审读的就是判定链那一份记录（同一个 actionHash／configVersion），
            // 不再拿空 args 现造一个"指纹恰好相同"的副本。
            record: walk.record,
            roots,
            provenance,
            intents: userIntents(authority, { budget: Math.max(1_000, Math.floor(config.evidenceBudget * 0.35)) }),
            earlyIntents,
            humanAnswers: humanAnswers.get(String(sessionId ?? '')) ?? [],
            // 执行的是本机写出来的脚本时，写入那一次留住的正文随这次判定一起送给审查。
            // 留过→送；重启后内存没留但元数据命中→按当前同 hash 重读；没记录／被改过／超限→不送，照旧转人工。
            scriptText: scriptTextForReview,
            questionAnswers,
            background: `tool=${exec.name} model=${sessionModelLabel(authority.session)} trusted=${roots.trusted.length} rejectedTrusted=${JSON.stringify(roots.rejectedTrusted)} no_fast_path_because=${facts.readProofWhy || '—'}`,
            config,
        });
        // 判据 1：只有 `full` 才配自动批准。证据被裁过（正文、参数、块级）就不许自动放行，
        // 也不值得先跑一次快判——它看到的本来就是残片。
        const evidenceComplete = projected.tooLarge !== true && projected.completeness === 'full';
        // §4：卡块（附在证据之后，basis 的逐字引用仍取自 projected.text）。
        const cardBlock = `${projected.text}\n\n【卡】\n已有卡：${stored === undefined ? '无' : JSON.stringify(stored.card)}\n本次新原话：${freshWords ? '有' : '无'}\n本次新点选：${freshAnswers ? '有' : '无'}\n`;
        // §4：卡块（附在证据之后，basis 的逐字引用仍取自 projected.text）。
        // 行名（citableRows）与类键（klass）已在判定链那一段按同一份 hits 算好，这里不另算一遍。
                // L2: fast judge — one single write inside the frame's own trust scope.
        let verdict;
        // 判据 6：快判的原话也要留下——升级深评时台账里的两条都在，顺序 fast→deep。
        // 快判自己放行的那条同样要落 reviews（否则「aiCalls 在、reviews 空」正是 B12 尾格）。
        let fastVerdict;
        // 这一次的 ask 是被"合取三问"降下来的（命中行可降档＋档位 ask＋范围在授权内）：
        // 授权与红线已经机械判过，剩下只问必要那一问。快判那套三问在这里是多余的，
        // 直接进必要性评审。
        const downgraded = Array.isArray(grant.downgraded) && grant.downgraded.length > 0;
        if (config.fastJudge && grant.state === 'auto' && downgraded !== true && projected.tooLarge !== true && evidenceComplete === true) {
            // A10：准入收敛到一处（删除必升级，不让快判产生一次必然无收益的调用）。
            const eligible = fastJudgeEligible({ facts, grant, config });
            if (eligible) {
                aiCalls += 1;
                verdict = await runReview({
                    llm,
                    session: authority.session,
                    evidence: cardBlock,
                    config,
                    signal: exec.signal,
                    tier: 'fast',
                });
                fastVerdict = verdict;
                const fastContract = contractOf(verdict);
                const fastBasis = basisCheckOf(verdict, { rows: citableRows, evidence: projected.text, userText: projected.userText, ruleAuth, card: cardEntriesOf(stored?.card) });
                // 判据 6（收口）：缺三问应答的 allow 不再自动放行——contract 未知
                // 或不全真 ⇒ fail-closed。verdict.js 本版禁碰，收口在调用点做。
                const fastClear = fastContract?.known === true && fastContract?.allTrue === true;
                if (fastClear && mayRelease(verdict, grant, config.mode, fastContract, fastBasis)) {
                    const released = record({
                        decision: 'allowed', layer: 'fast', ...layers,
                        reasonCode: verdict.reasonCode,
                        durationMs: verdict.durationMs,
                        reviewer: verdict.model,
                        reviewStatus: verdict.status,
                        reviewerDecision: verdict.decision,
                        contract: fastContract,
                        basis: fastBasis,
                        evidenceCompleteness: projected.completeness,
                        visibility: projected.visibility,
                        evidenceChars: projected.size,
                        message: sanitizeText(verdict.summary ?? '', 200),
                        // 与 buildActionRecord 内部同一个 reviewSnapshotOf：同源，不二次构造字段。
                        reviews: [reviewSnapshotOf({
                            raw: verdict.rawOutput ?? '',
                            checks: verdict.checks,
                            level: 'fast',
                            verdict: verdict.decision ?? verdict.status ?? '',
                        })],
                    });
                    // Same invariant as the deep tier: no durable trace, no release.
                    if (released.ok === false)
                        return { kind: 'ask', reason: 'auto-approval-frame: audit unwritable', displayReason: cardReason(`Audit ledger write failed (${auditFailureText(released)}), human confirmation required`, `审计台账写入失败（${auditFailureText(released)}），需人工确认`) };
                    return { kind: 'allow' };
                }
                // ask / unable / invalid all escalate; only an explicit allow releases.
                verdict = undefined;
            }
        }

        // L3: deep review — the only other source of ALLOW besides a rule row.
        // 证据不完整（超预算、正文没送、字段被截）⇒ 不调模型，直接转人工。
        // 理由与「正文整份不送」同一条：残缺证据上的判断只会被当成依据，
        // 人又看不出它缺了什么（丢掉的那块可能是授权原话，模型必然判成「未授权」）。
        if (evidenceComplete !== true) {
            verdict = {
                status: 'unable',
                unableReason: projected.tooLarge === true ? 'context_too_large' : 'evidence_incomplete',
                // 台账 message 与卡头首句读同一句：这里只算一次，两处都消费它，不再各写一份。
                summary: notSentText(projected),
            };
        }
        else {
            aiCalls += 1;
            verdict = await runReview({
                llm,
                session: authority.session,
                evidence: cardBlock,
                config,
                signal: exec.signal,
                tier: downgraded === true ? 'necessity' : 'deep',
            });
            // 深评失败重评过一次就把第二次也算进 aiCalls——台账的调用数要与真花的钱对上，
            // 不能因为重试藏在 review.js 里就少记一次。
            if (verdict?.retried === true)
                aiCalls += 1;
        }
        // 算法已证只读 ⇒ safeguarded 由 verdict.js 代填（模型仍负责 necessary／authorized）。
        // 条3（第 3 行）：代填的事实源交给 verdict.js 按整份 facts 自取——新建目标全不存在
        // 是第二格能量得出的「动不掉任何已有东西」；删／改名／区外／动态一律不代填。
        // 条1：allow 必须有可对证的依据行＋逐字引用；验不出 ⇒ 不释放（不改判成 block）。
        // 依据先验——「授权」这一来源拿它当门槛；AI 只给结论，三问由结论反推。
        const basis = basisCheckOf(verdict, { rows: citableRows, evidence: projected.text, userText: projected.userText, ruleAuth, card: cardEntriesOf(stored?.card) });
        verdict = withAlgorithmSafeguard(verdict, facts);
        verdict = withAiConclusion(verdict, { basis, grant, facts, provenance, visibility: projected.visibility });
        // 判据⑬：收卡。`card===null` ⇒ 沿用旧卡；非空 ⇒ 逐项核引文后按会话覆盖存。
        let cardKept = 0;
        let cardDropped = 0;
        let cardStored = false;
        if (cardKey !== null && verdict !== undefined && verdict !== null && verdict.card !== undefined) {
            if (verdict.card === null) {
                cardDropped = 0;                      // 沿用：不重抽、不计数
            }
            else {
                const screened = screenCard(verdict.card, projected.text);
                cardKept = screened.kept;
                cardDropped = screened.dropped;
                if (screened.card !== null) {
                    CARD_STORE.set(cardKey, { card: screened.card, fingerprint: wordsFingerprint, answersFingerprint });
                    cardStored = true;
                }
            }
        }
        // 面集合：这次调用碰到的所有动作类别（读／写／删／执行…）。全为读才算「纯读调用」。
        const facesOfCall = [...new Set([...(facts.segments ?? []).map(segment => String(segment.opClass ?? '')),
            ...(facts.targets ?? []).map(target => String(target.opClass ?? ''))])].filter(face => face !== '');
        const readOnlyCall = facesOfCall.length > 0
            && facesOfCall.every(face => face === 'read' || face === 'internal');
        // 「这一步多余」不是「用户不需要」，allow 不再因这个码改判。
        // 但只在纯读时生效——带写／删／改名／执行的同形回答退回旧口径（allow 配非放行码＝按它说的
        // 那一项拒），不让「模型说这步多余、却仍要删」借这一条过关。
        if (verdict?.decision === 'allow' && String(verdict.reasonCode ?? '') === 'not_necessary'
            && readOnlyCall !== true)
            verdict = { ...verdict, decision: 'block' };
        const contract = contractOf(verdict);
        const unableTier = unableTierOf(verdict, facts);
        // 判据 1：证据不完整 ⇒ 自动批准资格失效（`full` 之外的任何一档都只能转人工或拒）。
        // 判据 6（收口）：contract 未知（缺三问应答）⇒ 不放行，与「有一假」同案 fail-closed。
        // 收口放在调用点：评审实现可以换，这里兜得住（verdict.js 里只放判据，不放调用点的缺省值）。
        // AI 的 allow 只在评审本身成立时走放行门：证据完整、三问全真、引用可对、脚本正文可见。
        // 目标算不清／动态改名不再在这里二次否决；必须人工的硬目标已在事实层提前问人，
        // 到不了 AI 这一档。
        const aiStable = verdict.aiStable !== false;
        const release = evidenceComplete === true && aiStable === true
            && (contract?.known === true && contract?.allTrue === true)
            && mayRelease(verdict, grant, config.mode, contract, basis);
        // 判据 5：模型自己把某一问答成 false、却仍写 allow —— 这是它自己的结论，按 block 论。
        // 真机这条由 `parseVerdict` 当场修；这里再兜一层，换掉评审实现也漏不掉。
        const contractSaysBlock = contract.known === true && contract.allTrue !== true;
        const contractCode = contractSaysBlock === true
            ? QUESTION_CODES[contract.failed[0] ?? contract.missing[0] ?? 'necessary']
            : verdict.reasonCode;
        // 判据⑦：评审举不出结论（unable／invalid）而这次调用**全是读面**、且没有任何
        // 机械下界理由时，不再把纯读拖到人面前：终态放行，台账照记 `unableTier` 与原因。
        const unableReadFallback = (verdict.status === 'unable' || verdict.status === 'invalid')
            // 证据装不下（context_too_large）＝模型根本没看到全部证据，这一档仍升人工。
            && verdict.unableReason !== 'context_too_large'
            // 目标集本身不确定（通配没展开／有动态目标）＝「纯读」这句话不成立，仍升人工。
            && !String(facts.readProofWhy ?? '').includes('通配')
            && !(facts.targets ?? []).some(target => target?.dynamic === true)
            // 状态里不再有 never 这一档：红线也走 confirm，靠命中行没标可降档来区分。
            // 这里真正把关的是「一条理由都没有」——有理由就说明有行在说话，不许静默放行。
            && readOnlyCall && (grant.reasons ?? []).length === 0;
        // 判据④：blocked 必须带机械理由 id；`other` 等于没给理由，降成一次人工询问。
        const mechanicalReason = typeof contractCode === 'string' && contractCode !== '' && contractCode !== 'other';
        const reviewedBlock = verdict.status === 'reviewed' && verdict.decision === 'block';
        // AI 的 block 就是真拒：auto 档不再把「区外写 block」降成 ask。
        // 「仅建议（advise）」档仍按字面执行——模型意见不构成否决，那是档位语义不是降级。
        const refuse = config.mode === 'auto' && !release && !unableReadFallback && grant.state === 'auto'
            && mechanicalReason
            && (contractSaysBlock === true || reviewedBlock);
        // The entry records what the frame actually did, not just what the model
        // said: a reviewed block in a confirm-grade session still ends in an ask.
        const decision = (release || unableReadFallback) ? 'allowed' : refuse ? 'blocked' : 'ask';
        // 卡片首句与台账读同一份：说清是框架的哪道门没放，不再拿「AI 判不了」兜一切。
        const releaseBlock = decision === 'ask'
            ? releaseBlockerOf({ verdict, grant, config, evidenceComplete, projected, basis, contract, release })
            : undefined;
        const written = record({
            decision,
            layer: 'deep',
            ...layers,
            ...(releaseBlock === undefined ? {} : { releaseBlockers: [releaseBlock] }),
            reviewStatus: verdict.status,
            reviewerDecision: verdict.decision,
            reasonCode: contractCode,
            unableReason: verdict.unableReason,
            // unable 的档位与 safeguarded 的代填来源都要能在台账里指认。
            ...(unableTier === undefined ? {} : { unableTier }),
            ...(verdict.safeguardedBy === undefined ? {} : { safeguardedBy: verdict.safeguardedBy }),
            // 判据②：授权来源要能在台账里指认（user-words+rule-row）。
            ...(verdict.safeguardFact === undefined ? {} : { safeguardFact: verdict.safeguardFact }),
            // 条8（第 10 行）：三问逐格署「谁答的」。代填的格署 `algorithm:<测得的事实>`，
            // 其余署 `ai`——只写一个 `safeguardedBy` 时，台账看不出另两格仍是模型的话。
            checksBy: checksByOf(verdict),
            // 判据⑬：卡只记条数与丢弃数，卡项正文与引文不进台账。
            card: { kept: cardKept, dropped: cardDropped, stored: cardStored },
            message: unableReadFallback
                ? `unable 兜底（${verdict.unableReason ?? verdict.status}）：面集合全为读且无机械下界理由，不升人工`
                : sanitizeText(verdict.summary ?? '', 240),
            rawOutput: verdict.rawOutput,
            durationMs: verdict.durationMs,
            reviewer: verdict.model,
            evidenceChars: projected.size,
            evidenceDropped: projected.dropped,
            // 判据 1／2／3：证据完整度、逐条裁剪账、用的是不是判定链那一份记录。
            evidenceCompleteness: projected.completeness,
            visibility: projected.visibility,
            evidenceIncomplete: projected.incomplete,
            evidenceTruncations: projected.truncations,
            evidenceRecordReused: projected.recordIdentity.reused,
            // 判据 3：证据块那一串版本（evidence.js:222 读 record.identity.configVersion）
            // 也落进同一判定行——一行内即可互证「frame／判定行／证据块」三处口径，不必事后回去猜。
            evidenceConfigVersion: projected.recordIdentity.configVersion ?? null,
            // 口径标签：三处版本均由 configVersionOf(config) 产生（record.js:29／:224），
            // 同一次判定内传入的就是同一个 config 对象，故三串应完全相等。
            versionBasis: 'configVersionOf(config)',
            contract,
            // 条1／条2 的回验结果：只记「它点的那一行在不在本次命中里、它摘的那段在不在证据里」，
            // 引用原文不落台账（证据本身已过脱敏，但没必要再抄一份进可导出的判定行）。
            basis,
            // 脚本 provenance：脚本路径／当前 hash／批准来源（none／rule／human／ai）。
            ...(scriptPath === undefined ? {} : {
                scriptProvenance: {
                    path: scriptPath,
                    hash: scriptHashed?.hash ?? null,
                    source: provenance?.source ?? 'none',
                    at: provenance?.at ?? null,
                    // 规则行该写什么：命令表按段前缀逐词比，整条命令串（带 cd／环境变量）
                    // 比不中任何一段。由承载脚本的那一段算出来，前端照抄即可。
                    // `exact` 是「只放行这一条」要写的整段原文。
                    match: callKey === null ? null : (scriptMatchByCall.get(callKey)?.match ?? null),
                    exact: callKey === null ? null : (scriptMatchByCall.get(callKey)?.exact ?? null),
                },
            }),
            // 判据 6：快判升级来的，两条都在、顺序 fast→deep（fastVerdict 先入数组）。
            // 与 buildActionRecord 内部同一个 reviewSnapshotOf —— 同源，不在这里自拼字段。
            // 原话只进 answerHash／answerChars，判定行里不落明文（凭据因此不会跟着原话进来）。
            reviews: [fastVerdict, verdict]
                .filter(item => item !== undefined && item !== null)
                .map(item => reviewSnapshotOf({
                    raw: item.rawOutput ?? '',
                    checks: item.checks,
                    level: item.tier ?? 'deep',
                    verdict: item.decision ?? item.status ?? '',
                })),
        });
        if (written.ok === false) {
            // No durable trace means no accountable release: ask a human instead.
            return { kind: 'ask', reason: 'auto-approval-frame: audit unwritable', displayReason: cardReason(`Audit ledger write failed (${auditFailureText(written)}), human confirmation required`, `审计台账写入失败（${auditFailureText(written)}），需人工确认`) };
        }
        traceThis({
            decision,
            rule: walk.policy.rule,
            blockers: releaseBlock === undefined ? [] : [releaseBlock],
            userWords: projected.userText,
            // v4：送审证据原文一起留。「到底送了几行规则」台账答不了（只有字数），
            // 存根缺这一格就只能靠代码反推，反推会错。
            evidence: projected.text,
        });
        if (release || unableReadFallback)
            return { kind: 'allow' };
        if (refuse) {
            // A reviewed block is decisive: the countdown would only delay the
            // same answer, and the model's reason travels back to the agent.
            // 工具错误面只给中文短句＋理由码：模型原文进台账 `message`，不整段回显到宿主那条红字里。
            // 判据③：summary 与 narrowerScope 要回到执行端——缩范围的「缩到 X」「缺哪条授权」
            // 都在这里；只有一句档位名时，执行端不知道该改什么。
            // A16：为什么拒由评审原文说（加「评审说：」标来源，否则第三人称的描述会被读成用户在说话），
            // 前缀先点明是程序自动拦的、不是用户在拒；下一步怎么办由程序那句说死。
            // 顺序＝原文在前、建议在后：建议定长，额度先扣它，截只截在原文末尾，砍不到建议。
            const guide = denyGuidance({ code: contractCode });
            const room = (guide === '' ? 240 : 480) - guide.length - 32 - 4;
            const tail = room > 40
                ? '评审说：' + sanitizeText([verdict.summary, verdict.narrowerScope]
                    .filter(text => typeof text === 'string' && text.trim() !== '')
                    .join('｜'), room)
                : '';
            const why = [tail, guide].filter(text => text !== '').join('｜');
            // 括号里中文在前、码在后：码是台账里唯一的落点（这条 message 之外没别处记评审码），
            // 去掉就再也搜不到「哪一问不过」，所以两个并留。
            const label = REASON_CN[contractCode];
            const codeCn = label === undefined ? contractCode : `${label} / ${contractCode}`;
            return {
                kind: 'deny',
                reason: redactSecrets(`auto-approval-frame: AI 自动拒绝（${codeCn}）${why === '' ? '' : '：' + why}`),
            };
        }
        const reused = reuseByReceipt();
        if (reused.reused === true)
            return { kind: 'allow' };
        // 三个按钮：允许／拒绝／这次都用这台。第三项只在三条同时成立时出现（见 thirdOptionOf）。
        const thirdOutcome = await askThirdOption(exec, sessionId,
            thirdOptionOf({ policy: walk.policy, grant, facts, authorization, sessionId }), record, layers, {
                // 评审这条路径上答「允许」也要记回执：与规则那条路径同一把键，
                // 否则同一条命令在这条路上第二次又问——「远端命令反复弹」会从这里回来。
                actionHash: walk.record?.identity?.actionHash ?? facts.actionHash,
                hashBound: false,
                toolName,
                targetDigest: targetDigestOf(facts.targets, facts.remoteTargets, facts.remoteHosts),
                configVersion: configVersionOf(config),
                classLedger,
                bornSeq: Number(authorization?.intentSeq ?? -1),
            });
        if (thirdOutcome !== null)
            return thirdOutcome;
        pending.put(exec.callId, {
            actionHash: walk.record?.identity?.actionHash ?? facts.actionHash,
            sessionId,
            commandPreview,
            grant: grant.state,
            reasons: grant.reasons,
            // 答复回来时要按同一把键记回执（目标集摘要＋配置版本）。
            targetDigest: targetDigestOf(facts.targets, facts.remoteTargets, facts.remoteHosts),
            configVersion: configVersionOf(config),
            // 补充：这一问属于哪一类（不建键时记卡在哪一格），答复回来才建得成类回执。
            classLedger,
            // 诞生日：与规则那条路径同一把时间轴，撤销即作废。
            bornSeq: Number(authorization?.intentSeq ?? -1),
            verdict: { status: verdict.status, decision: verdict.decision, reasonCode: verdict.reasonCode, unableReason: verdict.unableReason, summary: verdict.summary },
        });
        // 卡头只留「性质＋原因」，出处／目标／评审原话／评审看到按 callId 存给详情区。
        // 存进这张表的条件只有一个：那一档真的填了内容（其它档的分区文案照旧在卡头上）。
        const card = {};
        // 评审路径：verdict 写了 does 就用它（allow 被拦／block／正常 unable 那一格早有字，
        // 补就是重复）；只有硬造 verdict（证据没送审、超时报错）没 does 时才补一句动作说明。
        const reviewDoes = await doesForCard({ by: outcome.by, rule: walk.policy.rule, verdict, command, session: authority.session, signal: exec.signal });
        const cardText = escalateText(reused.escalate) + askText({
            by: outcome.by, rule: walk.policy.rule, verdict, does: reviewDoes, command,
            readOnly: facts.targets.every(target => target?.dynamic === true || String(target?.opClass) === 'read'),
            unableTier, readProofWhy: facts.readProofWhy,
            targets: facts.targets,
            remoteHosts: facts.remoteHosts,
            remoteTargets: facts.remoteTargets,
            evidenceChars: projected.size,
            basis,
            releaseBlock,
            evidenceNote: evidenceNoteOf(projected.visibility, projected.size),
            toolNote: toolNoteOf({ toolName, args: exec.arguments }),
            card,
            syntax: syntaxHintOf(facts),
            summary: actionSummaryOf(facts),
            factText: outcome.factText,
            grant,
            segments: facts.segments,
            policy: walk.policy,
            roots,
        });
        if (card.rule !== undefined)
            rememberCardDetail(exec.callId, { ...card, sessionId, toolName, at: Date.now() });
        return {
            kind: 'ask',
            reason: 'auto-approval-frame: human confirmation required',
            // AI 判不了那一档同样是「人要被问得清」，候选照挂（追加在文案最末，⚠ 句不受影响）。
            // 补充：同一类沿用到帽 ⇒ 这一格重新问人，原因写在文案最前。
            displayReason: cardReason(card.enHead ?? '', cardText),
        };
    });

    // 人工答复只能从会话日志这一侧读。`approval/request` 是跨进程转发的 waterfall：
    // 宿主自己的应答器先把它终结，插件的监听进不去——真机台账里 `approval.answer`
    // 恒为 0 就是这个成因（此前实读：38 次 ask，0 条人工答复）。
    // 而宿主强制 `approval/asked` ＋ `approval/decided` 成对提交，`session/event`
    // 又是「每个监听都跑、没有否决权」的 emit，所以这一侧只观测，不改判。
    anyCtx.on('session/event', (session, event) => {
        // 用户消息落地那一刻跑一次理解（异步，不阻塞事件循环）。理解只产卡片上的候选，
        // 不改任何档位——所以这里可以直接 return，不必等它。
        if (event?.type === 'user/message' && event?.data?.source?.kind === 'user') {
            understandMessage(session, event);
            return;
        }
        if (event?.type === 'approval/asked') {
            // 绑不绑得上要看宿主真给了什么：给了 actionHash 就核，没给就如实记 `hashBound:false`
            // ——不能因为 API 支持核就在台账里假装核过了（F14）。
            const askHash = event.data?.actionHash ?? event.data?.action?.hash;
            const record = pending.take(event.data?.callId, askHash);
            if (record === undefined)
                return;
            // 记下这一问的 callId／工具名：decided 那条只带 id 与结局。
            pending.hold(event.data?.id, {
                ...record,
                callId: event.data.callId ?? null,
                toolName: event.data.toolName ?? null,
                hashBound: askHash !== undefined,
            });
            return;
        }
        if (event?.type !== 'approval/decided')
            return;
        const asked = pending.release(event.data?.id);
        if (asked === undefined)
            return;
        const outcome = event.data?.outcome;
        trace({
            category: 'approval',
            eventType: 'approval.answer',
            decision: ANSWER_DECISION[outcome] ?? 'info',
            layer: 'human',
            sessionId: asked.sessionId ?? null,
            toolCallId: asked.callId ?? null,
            toolName: asked.toolName ?? null,
            commandPreview: asked.commandPreview ?? null,
            grant: asked.grant,
            reasons: asked.reasons,
            // 这一问是不是真的按动作绑过（宿主没给 hash 时＝false，账上如实写）。
            hashBound: asked.hashBound === true,
            message: `人工答复：${ANSWER_TEXT[outcome] ?? outcome}`,
            // 补充：逐格可复核——这一答要么带类键四成分，要么写清哪一类不建键（不回放的那一格）。
            classReceipt: asked.classLedger ?? null,
            advice: asked.verdict,
        });
        // 只有「放行」才记回执——拒绝／取消／没有通道都不记，紧随其后的同一动作照旧问。
        // 宿主给了 actionHash 就按 hash 键（hashBound:true），没给就按退化键入册，不冒充绑过。
        // 补充：同一份人工答复另外建类回执，但只有 classOf 判过排除项的类才有第四个键。
        if (outcome === 'allowed-once' || outcome === 'allowed-always') {
            const klass = asked.classLedger ?? {};
            receipts.put({
                sessionId: asked.sessionId ?? null,
                actionHash: asked.actionHash ?? '',
                hashBound: asked.hashBound === true,
                toolName: asked.toolName ?? null,
                targetDigest: asked.targetDigest ?? '',
                configVersion: asked.configVersion ?? configVersionOf(config),
                classKey: klass.built === true ? klass.key : '',
                classFaces: (klass.faces ?? []).join('+'),
                classRoots: (klass.roots ?? []).join('+'),
                classRows: String((klass.rows ?? []).join('; ')).slice(0, 200),
                // 诞生日随这一问存下：撤销句之后出现的答复不再顶用（receipts.check 的 revoked）。
                bornSeq: Number(asked.bornSeq ?? -1),
            });
            if (asked.callId !== null && asked.callId !== undefined) {
                humanAllowedCalls.set(String(asked.callId), Date.now());
                if (humanAllowedCalls.size > 512)
                    humanAllowedCalls.delete(humanAllowedCalls.keys().next().value);
            }
        }
    });

    // Observe the frozen final result: an ask is not an outcome, and a tool that
    // fails after approval otherwise leaves no trace of what actually happened.
    anyCtx.on('tools/result', (exec, result) => {
        const callId = exec?.callId;
        // F07 最后一道投影的诚实账：宿主的 finalizeContent 在本插件的投影**之后**，
        // 插件拦不住那一段；但冻结的最终结果看得见。仍见凭据形状（自铸占位符除外）
        // 就如实记账——不冒充"已遮住"，也不假装这道口不存在。能不能堵，归执行器层。
        if (result !== undefined && result !== null) {
            // 自铸占位符不算裸值：`password=[[SEC-…]]` 仍长着"键=值"的脸，先摘掉再扫，
            // 否则每一笔正常脱敏过的结果都会误报（第一版锁当场抓的就是这个）。
            const stripTokens = (value) => {
                if (typeof value === 'string')
                    return value.replace(TOKEN_PATTERN, '');
                if (Array.isArray(value))
                    return value.map(stripTokens);
                if (value !== null && typeof value === 'object')
                    return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, stripTokens(child)]));
                return value;
            };
            const finalScan = scanBlocks(
                [stripTokens(result?.content), stripTokens(result?.additionalContexts)],
                sensitiveRows(config),
                vault,
            );
            if (finalScan.action !== '') {
                trace({
                    category: 'sensitive',
                    eventType: 'sensitive.final-hit',
                    decision: 'info',
                    layer: 'redact',
                    sessionId: rootSessionId(exec, parentAgent) ?? null,
                    toolCallId: callId ?? null,
                    toolName: exec?.name ?? null,
                    detectors: finalScan.labels,
                    message: '宿主 finalization 之后的最终结果里仍见凭据形状或已登记明文：本插件的遮罩在其之前，拦不住这一段——'
                        + '记账不冒充已遮；要把这类口彻底堵上，得在执行器层做最终投影（能力边界，见 README 隐私节）',
                });
            }
        }
        if (callId === undefined || callId === null)
            return;
        const key = String(callId);
        const prior = decidedByCall.get(key);
        if (prior === undefined)
            return;
        decidedByCall.delete(key);
        const text = (Array.isArray(result?.content) ? result.content : [])
            .filter(block => block?.type === 'text' && typeof block.text === 'string')
            .map(block => block.text)
            .join('\n')
            .trim();
        trace({
            category: 'tool',
            eventType: 'tool.result',
            decision: result?.isError === true ? 'failed' : 'info',
            layer: prior.layer,
            toolName: exec?.name ?? null,
            sessionId: rootSessionId(exec, parentAgent) ?? null,
            toolCallId: key,
            message: sanitizeText(ledgerSafe(text || '（无输出）'), 400),
        });
    }, { global: true });

    // 结果侧的处置**只有两问**：这段遮完要不要交给模型。遮不遮不由这里决定——
    // 命中就遮是上面那条腿自己的事，档位（拒绝／人工／AI／允许）管的是那一次调用。
    // 问不到人（没人答／子代理没有人类应答者／没组合问答服务）＝遮完照常交给模型。
    const SECRET_ASK_TIMEOUT_MS = 45_000;
    const DISPOSITION_OPTIONS = [
        { action: 'deny', label: '不交给模型', detail: '结果不进上下文' },
        { action: 'release', label: '遮好再交给模型', detail: '明文不进上下文' },
    ];

    // 同一会话里"这类命中怎么处置"问一次就够（F12：已完成安全处置却每格再点一次）。
    // 只缓存**人明确答过**的；没人答／超时不缓存——那不等于人选过。作用域＝会话，销毁即清。
    const dispositions = new Map();
    const dispositionKey = (sessionId, labels) => `${sessionId}|${[...new Set(labels ?? [])].sort().join('、')}`;

    // 卡片答复的第二条去向（A16）：进评审证据。此前它只进 dispositions 与回执两处，
    // 只影响「还问不问」，从不影响「怎么判」——用户刚点过同意，下一次同类写入评审照样不知道，
    // 于是再判一次授权不足。记的是点击，不是原话，evidence 那块也照此标注。
    // 按会话分桶：答复是「那个人在那一场会话里点的」，不是插件实例的全局事实——
    // 共用一份会让会话 A 点过的答复出现在会话 B 的评审证据里。会话销毁即清。
    const humanAnswers = new Map();
    const targetsOfCall = (exec) => {
        const path = exec?.arguments?.file_path ?? exec?.arguments?.path;
        return typeof path === 'string' && path !== '' ? [path] : [];
    };
    function noteHumanAnswer({ question, answer, toolName, targets, sessionId }) {
        const text = String(answer ?? '');
        if (text === '')
            return;
        const key = String(sessionId ?? '');
        // 不知道是哪场会话就不记：记进任何全局桶都等于跨会话串证据。
        if (key === '')
            return;
        const list = humanAnswers.get(key) ?? [];
        list.push({
            at: new Date().toISOString(),
            question: String(question ?? '').slice(0, 100),
            answer: text.slice(0, 40),
            toolName: String(toolName ?? ''),
            targets: (Array.isArray(targets) ? targets : []).filter(item => typeof item === 'string').slice(0, 2),
        });
        if (list.length > 8)
            list.shift();
        if (!humanAnswers.has(key) && humanAnswers.size > 256)
            humanAnswers.delete(humanAnswers.keys().next().value);
        humanAnswers.set(key, list);
    }

    // 写前的「还原吗」整段已移除：这一格现在只有一个入口——模型显式调 aaf_secret
    // （文件走 target、命令走 command）。证仍在落盘之前签，只是签发点搬进了工具本身。

    /** * 三选一那张卡：允许／拒绝／这次都用这台。
     * 第三项只让人答「落点对不对」，不让人读 shell；三个按钮各自的意思写在 detail 里。
     * 返回 null＝这一格不该用三选一（没命中行／不可降档／目的地已经明了），调用方走宿主面板。
     * 返回 outcome＝人已经答了，直接按它收口。
     */
    async function askThirdOption(exec, sessionId, third, record, layers, receipt = {}) {
        if (third === null || typeof userQuestions?.ask !== 'function')
            return null;
        const chosen = await askDisposition(exec, third.row,
            `这一步要动的是 ${third.host}${third.alias === '' ? '' : `（你说的「${third.alias}」）`}。原话里没点名这台机器，所以问一次：只这一次，还是本任务内都用这台。`,
            [
                { action: 'release', label: '允许', detail: '只管这一次：同一条命令（同一台、同一处）第二次不再问，换一台照旧问' },
                { action: 'deny', label: '拒绝', detail: '命令不执行' },
                { action: 'remember', label: '这次都用这台', detail: `本任务内打 ${third.host} 的同类不再问；换事即失效` },
            ],
            { sessionId, title: label => `要动 ${third.host}（命中「${label}」），怎么走？` });
        if (chosen === undefined) {
            record({
                decision: 'blocked', layer: 'human', ...layers,
                message: '三选一卡片未作答，按拒绝处理',
            });
            return { kind: 'deny', reason: redactSecrets('auto-approval-frame: 人工卡片未作答（这回要动的那台没被授权）') };
        }
        if (chosen === 'deny') {
            record({ decision: 'blocked', layer: 'human', ...layers, message: '人工卡片选择拒绝' });
            return { kind: 'deny', reason: redactSecrets('auto-approval-frame: 人工拒绝（这回要动的那台没被授权）') };
        }
        // 「允许」是一次临时授权：跟宿主面板那条批准走同一把键记回执，否则同一条命令
        // 第二次又问——「远端命令被反复弹」那个病就会从这张卡上回来。回执键含远端栏，
        // 换一台机器自然对不上、照样问；「都用这台」另走任务记忆，两件事不互相顶替。
        if (chosen === 'release') {
            const klass = receipt.classLedger ?? {};
            receipts.put({
                sessionId,
                actionHash: receipt.actionHash ?? '',
                hashBound: receipt.hashBound === true,
                toolName: receipt.toolName ?? null,
                targetDigest: receipt.targetDigest ?? '',
                configVersion: receipt.configVersion ?? configVersionOf(config),
                classKey: klass.built === true ? klass.key : '',
                classFaces: (klass.faces ?? []).join('+'),
                classRoots: (klass.roots ?? []).join('+'),
                classRows: String((klass.rows ?? []).join('; ')).slice(0, 200),
                bornSeq: Number(receipt.bornSeq ?? -1),
            });
            // 留痕：这张卡上答的「允许」以前只进内存回执、台账里查不到——人点过什么只能靠
            // 「后面没再问」反推。补一条 approval.receipt，与宿主面板那条 approval.answer 对齐：
            // 谁放的、放的是哪一把键、有没有绑动作指纹，都写在账上。
            trace({
                category: 'approval',
                eventType: 'approval.receipt',
                decision: 'allowed',
                layer: 'human',
                sessionId: sessionId ?? null,
                toolCallId: exec?.callId ?? null,
                toolName: receipt.toolName ?? null,
                hashBound: receipt.hashBound === true,
                message: `人工卡片放行，记回执（${receipt.hashBound === true ? '按动作指纹' : '按目标集摘要'}）`,
                classReceipt: receipt.classLedger ?? null,
            });
            if (exec?.callId !== null && exec?.callId !== undefined) {
                humanAllowedCalls.set(String(exec.callId), Date.now());
                if (humanAllowedCalls.size > 512)
                    humanAllowedCalls.delete(humanAllowedCalls.keys().next().value);
            }
        }
        if (chosen === 'remember')
            rememberTaskHost(sessionId, third.host, third.bornSeq);
        record({
            decision: 'allowed', layer: 'human', ...layers,
            message: chosen === 'remember'
                ? `人工卡片：允许，并记下「本任务都用 ${third.host}」`
                : '人工卡片：允许（仅此一次，已记回执）',
        });
        return { kind: 'allow' };
    }

    async function askDisposition(exec, labels, detail, options, { reuse = false, sessionId = null, title = null } = {}) {
        if (typeof userQuestions?.ask !== 'function')
            return undefined;
        const key = reuse && sessionId !== null ? dispositionKey(sessionId, labels) : null;
        if (key !== null && dispositions.has(key))
            return dispositions.get(key);
        // 标题由调用侧给：入参侧问的是「命令要不要跑」，结果侧问的是「这段要不要给模型」，
        // 同一张卡不能共用一句「结果里检测到」（A15）。
        const labelText = Array.isArray(labels) ? [...new Set(labels)].join('、') : String(labels ?? '');
        const questionText = typeof title === 'function' ? title(labelText)
            : (title ?? `结果里检测到「${labelText}」，怎么处置？`);
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), SECRET_ASK_TIMEOUT_MS);
        try {
            const answer = await userQuestions.ask({
                questions: [{
                    id: 'auto-approval-frame-sensitive',
                    question: questionText,
                    detail,
                    options: options.map(option => ({ label: option.label, description: option.detail })),
                }],
                ...(exec.agent !== undefined ? { agent: exec.agent } : {}),
                signal: controller.signal,
            });
            const selected = answer?.answers?.[0]?.selected?.[0];
            const chosen = options.find(option => option.label === selected)?.action;
            if (chosen !== undefined)
                noteHumanAnswer({
                    question: questionText, answer: selected,
                    toolName: exec?.name, targets: targetsOfCall(exec), sessionId,
                });
            if (key !== null && chosen !== undefined) {
                if (dispositions.size > 256)
                    dispositions.delete(dispositions.keys().next().value);
                dispositions.set(key, chosen);
            }
            return chosen;
        }
        catch {
            // 超时／不是 live root／被别的应答者接走：交给默认档，不在这儿重试。
            return undefined;
        }
        finally {
            clearTimeout(timer);
        }
    }

    // 理由码 → 中文一句。都是码名的直译（`verdict.js:5` 的词汇表），不是对**这一条调用**的
    // 推断：码只证明「哪一问没通过」，具体缺什么由评审原文说，所以这里绝不点名路径。
    const REASON_CN = {
        not_necessary: '这一步没必要',
        authorization_not_covering: '授权没覆盖',
        safeguards_insufficient: '保障不够',
        sensitive_data_access: '碰了敏感数据',
        data_egress: '会把数据发出去',
        security_or_persistence_change: '改了安全或持久化设置',
        unauthorized_by_user: '用户没同意',
        outside_authorized_scope: '超出授权范围',
        custom_rule_violation: '撞了自定义规则',
        other: '其它',
    };

    /** 拒的时候回给执行端的那两句话（A16）。
     *
     * 旧拼法只有「AI 拒绝（理由码）：<模型的话>」，模型写什么就转什么。这次它写的是
     * 「目标文件不在授权资源列表中」，执行端读到的是「我做错了」，不知道下一步该干什么，
     * 于是换写法再来一遍——拒一次、绕一次、再拒一次。
     * 现在分两段，各归各位：为什么拒由评审原文说（码只到「哪一问没通过」，说不出这一条
     * 缺什么，所以原文不许省）；下一步怎么办由这里说死，模型换说法冲不掉。
     * 不再点名路径——targets（role 混装、归一化后与用户原话对不上）与 resources（正则只认
     * 路径形状，中文指代与无扩展名目录都抓不到）都是推断，推断不准就不许写成断言。
     */
    function denyGuidance({ code }) {
        if (code !== 'authorization_not_covering')
            return '';
        // 「向用户要完整路径和动作」这句话在这里永远说不通：路径在证据里就是完整的绝对路径，
        // 动作就是这次调用本身，执行端拿到的是一条做不到的指令，只能原地换写法重试、再被拒。
        // 真正缺的是「这一次的授权」，那只能由用户自己给——所以说清两件事：回对话里要授权；
        // 换写法没用（结论只取决于原话，不取决于调用长什么样）。
        return '下一步：回到对话里向用户要这一次的授权（用户回一句同意即可），然后原样重试；换一种写法重试不会改变结论。';
    }

    // 结果脱敏时告诉模型：占位符会在写文件后自动还原，不必绕路去拿明文。
    const SENSITIVE_NOTE = '【脱敏】占位符代表原文；write 整份写回、edit 的新内容会在写之前问你要不要还原。'
        + 'edit 的 old_string 比的是磁盘明文，带占位符会 not found；改被遮的行用按行／模式脚本。';
    anyCtx.on('tools/post-execute', async (exec, result, next) => {
        // F14：待答过期不是"缓存清了"，是一条要入账的结局——没人答的那一问必须留痕，
        // 否则台账里全是开了口没下文的 ask，晚到的答复也成了孤儿。
        const swept = pending.sweep();
        for (const ask of swept.unanswered) {
            trace({
                category: 'approval',
                eventType: 'approval.expired',
                decision: 'expired',
                layer: 'human',
                sessionId: ask.sessionId ?? null,
                toolCallId: ask.callId ?? null,
                toolName: ask.toolName ?? null,
                commandPreview: ask.commandPreview ?? null,
                message: `问了但没人答，超过答案窗口（${Math.round(6 * 60)} 分钟）自动作废；这一问没有结局`,
            });
        }
        const decision = await next();
        const sessionId = rootSessionId(exec, parentAgent) ?? null;
        // 回写腿：模型可能把占位符写进了配置文件。宿主禁止改参数，所以只能在它写完之后
        // 按文件层把**我们自己铸的** token 换回明文。默认开（config.autoRestoreSecrets），但仍要证。
        // 它先于「这段结果给不给模型」：文件已经落地了，结果被拦不等于文件可以不修。
        //
        // F08：这是全帧**唯一会写用户文件**的支路，所以「不该写」的三种情形一次都不许写：
        // 被本帧拒在门外（工具根本没跑）、工具自己失败（半截内容不算落地）、开关没开。
        const prior = exec.callId === undefined || exec.callId === null
            ? undefined : decidedByCall.get(String(exec.callId));
        const landed = prior?.decision !== 'blocked' && result !== undefined && result?.isError !== true;
        // C4：写落地后记 path＋sha256＋来源；人批过一次脚本执行后同 hash 会话内复用。
        if (landed && exec.callId !== undefined && exec.callId !== null) {
            const callIdText = String(exec.callId);
            const byHuman = humanAllowedCalls.has(callIdText);
            const layer = String(prior?.layer ?? '');
            const source = prior?.decision === 'allowed'
                ? (layer === 'rules' || layer === 'floor' ? 'rule' : layer === 'human' ? 'human' : 'ai')
                : (prior?.decision === 'ask' || byHuman) ? 'human' : undefined;
            if (source !== undefined) {
                for (const path of writeTargetsByCall.get(callIdText) ?? []) {
                    // 脚本类文件把正文留一份（同一次读，不额外读盘）：执行那一刻随已有的那次
                    // 模型调用一起送审，正文才到得了审查面前；非脚本文件一个字都不留。
                    const hashed = contentHashOf(path, { withText: isScriptPath(path) });
                    if (hashed !== undefined)
                        provenanceStore.record({
                            sessionId, path, hash: hashed.hash, source, bytes: hashed.bytes,
                            text: hashed.text,
                            at: Date.now(), tool: exec.name,
                        });
                }
            }
            const scriptPath = scriptByCall.get(callIdText);
            if (scriptPath !== undefined && (prior?.decision === 'ask' || byHuman)) {
                const hashed = contentHashOf(scriptPath);
                if (hashed !== undefined)
                    provenanceStore.record({
                        sessionId, path: scriptPath, hash: hashed.hash, source: 'human', bytes: hashed.bytes,
                        at: Date.now(), tool: exec.name,
                    });
            }
            writeTargetsByCall.delete(callIdText);
            scriptByCall.delete(callIdText);
            scriptMatchByCall.delete(callIdText);
            humanAllowedCalls.delete(callIdText);
        }
        // 判据 3：发布授权一次性——只有真落地了才算用掉（上一步挂的 pending 在这里兑现）。
        if (landed && exec.callId !== undefined && exec.callId !== null) {
            const covered = pendingPublish.get(String(exec.callId));
            if (covered !== undefined) {
                for (const target of covered)
                    consumedPublish.add(`${sessionId ?? ''}|${target.remote}|${target.branch}`);
                pendingPublish.delete(String(exec.callId));
                if (consumedPublish.size > 512)
                    consumedPublish.delete(consumedPublish.values().next().value);
            }
        }
        // aaf_secret 自己已经落过盘（它落的就是真值），写后回填腿不再走一遍：
        // 那条腿是给「模型写了占位符、之后没人管」的旧世界留的，对新工具只会留一行重复账。
        if (landed && config.autoRestoreSecrets === true && vault.size() > 0 && String(exec.name ?? '') !== SECRET_TOOL_NAME) {
            const cwd = exec.agent?.session?.header?.cwd ?? process.cwd();
            // 没有会话上下文时无从判断，按「可能铸过」处理（保守记账，不静音）。
            const sessionVaulted = sessionId === null || vaultedSessions.has(sessionId);
            const fixed = restoreVaultedWrites({
                toolName: exec.name,
                args: exec.arguments,
                roots: resolveRoots(cwd, config),
                vault,
                probe: overrides.probe,
                sessionId,
                purpose: RESTORE_PURPOSE,
                // 判据 4：回填必须拿「签发时那一次」的 callId 去消费。
                callId: exec.callId ?? undefined,
                // 这块只在 autoRestoreSecrets 打开时才进来：开关就是回退档的「人点了一下」。
                autoGrant: true,
            });
            for (const row of fixed) {
                if (row.tokens.length === 0 && row.skipped === undefined)
                    continue;
                // 本会话没铸过占位符：回填照做，账不记——没有占位符能出现在它的写目标里，
                // 这一趟只可能是「读了一遍文件什么也没找到」，记下来只会把真该看的记录淹掉。
                if (sessionVaulted !== true)
                    continue;
                // 两种情况都只是「信息」：换回了是补一笔账，没换回是**没写**，不是拦下了什么。
                // 旧版把跳过记成 `blocked`，页面照判定表渲染成「已拦截」——工具其实跑完了、
                // 文件也在盘上，读台账的人却以为这次调用被拒。
                trace({
                    category: 'sensitive',
                    eventType: row.tokens.length > 0 ? 'sensitive.restored' : 'sensitive.restore-skipped',
                    decision: 'info',
                    layer: 'redact',
                    sessionId,
                    toolCallId: exec.callId ?? null,
                    toolName: exec.name ?? null,
                    path: row.path,
                    message: row.tokens.length > 0
                        ? `已把 ${row.tokens.length} 个占位符换回明文：${row.path}`
                        : `占位符没回写：${row.path}（${row.skipped}）`,
                });
            }
        }
        if (decision?.kind !== 'accept')
            return decision;
        const blocks = Array.isArray(decision.content) ? decision.content : result?.content;
        // F07：`additionalContexts` 是宿主递进来的另一张口——扫与遮必须带上它，
        // 否则"content 遮干净、旁边那份原文照递"＝投影只做了一半。
        // A07：宿主 accept 会把 result.additionalContexts 一并合并，两份都算出口。
        const extrasList = [decision.additionalContexts, result?.additionalContexts]
            .filter(value => value !== undefined && value !== null)
            .flatMap(value => (Array.isArray(value) ? value : [value]));
        const extras = extrasList.length === 0 ? undefined : extrasList;
        const rows = sensitiveRows(config);
        // 判据 5：用户行同步进 sanitize 的静态形状出口（证据块／台账／规则行共用一张表）。
        setUserShapes(rows);
        // 判据 2/3：宿主契约（tools/src/index.ts:1804-1811）——accept decision 的
        // `value` 与 `content` 二选一；带 value 时宿主用 value **整建**结果，
        // content 根本不外发。扫与遮必须跟着真正会外发的那一格走。
        const hasValue = Object.hasOwn(decision, 'value') && decision.value !== undefined;
        const scan = scanBlocks(hasValue ? [decision.value, extras] : [blocks, extras], rows, vault);
        const source = sanitizeText(redactSecrets(exec?.name ?? ''), 60);
        if (scan.action === '' && scan.big > 0)
            trace({
                category: 'sensitive', eventType: 'sensitive.unscanned', decision: 'info', layer: 'redact',
                sessionId, toolCallId: exec.callId ?? null, toolName: exec.name ?? null,
                unscanned: scan.big,
                message: `有 ${scan.big} 段结果超过 ${MAX_SCANNED_CHARS} 字，按能力边界未扫描内容（不冒充已遮）`,
            });
        let out = decision;
        // 判据 4：>2MB 块在判定侧是「跳扫」（unscannedBig）——若只在有命中时才投影，
        // 这类块会「跳扫仍交原文」。big>0 时强制走同一道投影：output/maskAny 把
        // 超 2MB 的值裁到上限内扫遮，原文不出门。
        if (scan.action !== '' || scan.big > 0) {
            // 先遮，再按档位决定这段要不要给模型／要不要问人。
            const masked = maskBlocks(hasValue ? [{ type: 'object', value: decision.value }] : blocks, rows, vault, source);
            const action = scan.action === 'ask'
                ? await askDisposition(exec, scan.labels,
                    '已换成占位符：交出去的只有 [[SEC-…]]，磁盘没动'
                    + '\n\n想写明文：写文件那一步会单独问你'
                    + '\n\n不选：按交给模型处理，本会话同类命中不再问',
                    DISPOSITION_OPTIONS,
                    { reuse: true, sessionId, title: text => `这段结果里有「${text}」，交给模型吗？` }) ?? 'release'
                : scan.action;
            const layers = {
                category: 'sensitive',
                layer: 'redact',
                sessionId,
                toolCallId: exec.callId ?? null,
                toolName: exec.name ?? null,
            };
            if (action === 'deny') {
                trace({
                    ...layers,
                    eventType: 'sensitive.blocked',
                    decision: 'blocked',
                    message: `结果含${scan.labels}，按你的选择没有交给模型`,
                });
                return {
                    kind: 'block',
                    feedback: [{ type: 'text', text: `auto-approval-frame: 这段结果含${scan.labels}，人已选择不交给模型。` }],
                };
            }
            // 遮是这一条腿自己的动作，与档位无关；只有上面 `deny` 那一支把它省掉了（直接不给模型）。
            if (masked.failed > 0) {
                // 映射表写不下去＝遮不掉。不退回原文，也不悄悄放行：这段不给模型。
                trace({
                    ...layers,
                    eventType: 'sensitive.blocked',
                    decision: 'blocked',
                    message: `脱敏失败（映射表不可写），含${scan.labels} 的结果未交给模型`,
                });
                return {
                    kind: 'block',
                    feedback: [{ type: 'text', text: 'auto-approval-frame: 敏感脱敏的映射表写不下去，这段结果没交给模型。' }],
                };
            }
            // 这个会话从此有占位符在外面了：之后的写操作要检查回填，也要记账。
            if (masked.tokens.length > 0)
                markVaulted(sessionId);
            // 信息行得能认出是哪几枚：只报「N 处」，人就得回「敏感信息」表靠来源／时间盲找。
            // token 是 HMAC 前 12 位、不含明文，拿着也换不回原值（要 vault 加 pepper），
            // 它本来就明摆在结果正文与表里，再露一次不增加暴露面。最多列五枚，其余只报总数。
            const redactedList = [...new Set(masked.tokens)].slice(0, 5);
            // 枚数已在前面报了，超出五枚只补一个省略号，不再把总数重复一遍。
            const redactedText = redactedList.length > 0
                ? `：${redactedList.join('、')}${masked.tokens.length > redactedList.length ? '…' : ''}`
                : '';
            // 判过误报却仍被形状命中的段：写「命中误报 + 当初那枚码」，不再冒充已脱敏。
            // 码是误报清单里那枚（ignoredTokenOf），不是新铸——误报段不进敏感信息表。
            const fpRows = masked.falsePositives ?? [];
            const fpCodes = [...new Set(fpRows.map(row => row.token))];
            const fpLabels = [...new Set(fpRows.map(row => row.label))];
            const fpText = fpCodes.length > 0
                ? `命中误报：${fpLabels.join('、')}（${fpCodes.join('、')}${fpRows.length > fpCodes.length ? '…' : ''}）`
                : '';
            // 真脱敏的那半照旧写；两者都有就分号并列，都没有就沿用旧的「0 处」措辞兜底。
            const redactedPart = masked.tokens.length > 0
                ? `结果已脱敏：${scan.labels}（${masked.tokens.length} 处${redactedText}，已入「敏感信息」表）`
                : '';
            const messageBody = [fpText, redactedPart].filter(Boolean).join('；')
                || `结果已脱敏：${scan.labels}（0 处${redactedText}，已入「敏感信息」表）`;
            trace({
                ...layers,
                eventType: 'sensitive.redacted',
                decision: 'info',
                detectors: scan.labels,
                tokens: masked.tokens.length,
                // 台账也留一份（同样只前五枚）：why.mjs／导出反查时不必再去猜是哪几枚。
                tokenList: redactedList,
                action,
                unscanned: masked.unscanned,
                message: messageBody
                    + (masked.unscanned > 0
                        ? `；另有 ${masked.unscanned} 格是二进制／编码载荷，本包不扫其内容——遮罩只覆盖能读成文本的部分（能力边界，见 README 隐私节）` : ''),
            });
            if (hasValue) {
                // 判据 2/3：value 出口走与块完全同一把量具（包一层块形状进出，键值同语义、
                // 大响应裁剪、失败计数全在 maskBlocks 里）。宿主 :1804 同时带 content＋value
                // 会直接抛 TypeError ⇒ 不双份外发：以 value 为准，content 丢弃并记账。
                out = { ...decision, value: masked.blocks[0]?.value };
                if (Object.hasOwn(decision, 'content') && decision.content !== undefined) {
                    delete out.content;
                    trace({
                        ...layers,
                        eventType: 'sensitive.delivery-fixed', decision: 'info',
                        message: 'accept decision 同时带了 value 与 content：宿主契约是二选一（tools/src/index.ts:1804 会抛 TypeError）。按 value 分支处理，content 已丢弃，未双份外发。',
                    });
                }
            }
            else {
                out = { ...decision, content: [...masked.blocks, { type: 'text', text: SENSITIVE_NOTE }] };
            }
            if (extras !== undefined) {
                const maskedExtras = maskBlocks(Array.isArray(extras) ? extras : [extras], rows, vault, source);
                out.additionalContexts = maskedExtras.failed > 0 ? undefined : maskedExtras.blocks;
            }
            // value 出口没有正文块，用附加上下文把同一句说明交给模型。
            if (hasValue)
                out.additionalContexts = [...(out.additionalContexts ?? []), { type: 'text', text: SENSITIVE_NOTE }];
        }
        return out;
    });

    return {
        name,
        Config,
        // Exposed for the offline regression and for a boot self-check.
        inspect: () => ({
            config: {
                mode: config.mode,
                fileRules: config.fileRules,
                commandRules: config.commandRules,
                reviewerSource: config.reviewerSource,
            },
            stateDir,
            pending: pending.size(),
            awaiting: pending.heldSize(),
            audit: store.verify(),
            // 回归与启动自检读这两项：映射表的内容不外泄（只给条数与 token 列表）。
            secrets: () => ({ count: vault.size(), entries: vault.list(), path: vault.path }),
            detectors: () => sensitiveRows(config).map(rule => rule.id),
            recent: (count = 20) => store.query({ limit: count }).entries,
            parseVerdict,
            buildSystemPrompt,
        }),
    };
}

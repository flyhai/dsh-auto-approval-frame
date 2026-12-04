// 任务理解（第六条的下半段）：把用户原话里**正则抽不出**的目标词，
// 交给模型做受约束的提名，供卡片上那一次指认使用。
//
// 职责边界（一条都不能越）：
//  - 只产候选，不落表 —— 表是卡片上用户点过一下才有的（见 `gate.js` `hostsOf` 上方注释）；
//  - 不参与判定 —— gate／grant／ladder 一个字段都不读它，模型说什么都不构成放行；
//  - 不重复算 —— 同一条消息只理解一次，结果由调用方按会话缓存；
//  - 失败即无 —— 超时／解析错／引文核不过，一律当没有候选，命令照原档位走。
//
// 它跟 `review.js` 是两条独立通路：那条问「这条命令能不能放」，这条只问
// 「这句话点名的目标是谁」。同一句话、同一个模型，但输入输出、调用时机、
// 失败后果都不同——评审失败会转人工，理解失败只是少一个候选。
import { resolveReviewRoute } from './review.js';
import { redactSecrets } from './sanitize.js';

/** * 值得送去理解的句子长什么样：部署类动词＋地点词，或一个 2–3 位裸数字。
 * 只做粗筛——命中才花钱，漏掉的下一句仍有机会。裸数字排除日期形状与小数。
 */
const DEPLOY_HINT = /(部署|推到|推送|拷到|传到|放到|放在|迁到|装到|发到|同步到|连到|登录|那台|这台|生产|测试|线上|面板)/;
// 冒号两侧的数字是时刻、横线两侧是日期，都不是主机段。
const BARE_NUMBER = /(?:^|[^\d.\-:])(\d{2,3})(?![\d.\-:])/;

/** 粗筛：这句话值不值得送去理解。纯函数，不碰 IO。 */
export function shouldUnderstand(text) {
    const value = String(text ?? '');
    if (value.trim() === '')
        return false;
    return DEPLOY_HINT.test(value) || BARE_NUMBER.test(value);
}

/** * 从一批已知主机里数出「网段」：前三段完整、出现至少 `minSeen` 次的前缀。
 * 网段只从**已经见过的地址**里统计，不由模型、也不写死——换个项目、换个网段照样成立。
 */
export function netsFromHosts(hosts, { minSeen = 3, max = 4 } = {}) {
    const counts = new Map();
    for (const host of hosts ?? []) {
        const matched = /^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$/.exec(String(host ?? '').trim());
        if (matched === null)
            continue;
        const prefix = `${matched[1]}.`;
        counts.set(prefix, (counts.get(prefix) ?? 0) + 1);
    }
    return [...counts]
        .filter(([, seen]) => seen >= minSeen)
        .sort((a, b) => b[1] - a[1])
        .slice(0, max)
        .map(([prefix]) => prefix);
}

const SYSTEM = [
    '你在把用户的任务原话翻译成一张目标清单，供人工确认。',
    '规则：',
    '1. 只列原话里点名的目标，不推断、不补全、不列「可能需要」的东西。',
    '2. 每条必须给 evidence：从原话里逐字复制的片段，不得改写、不得拼接。',
    '3. candidate 只接受两种值：已知网段内的 IPv4，或已知主机清单里已有的一项。',
    '4. 认不出就整条不输出；宁可少列，不许猜。',
    '5. 只输出 JSON 数组，不输出任何解释文字。',
].join('\n');

/** 拼这一次的问句。输入是**抽不出的那几句**，不是整份会话。 */
export function buildUnderstandPrompt({ sentences = [], nets = [], hosts = [] } = {}) {
    const lines = sentences
        .map(text => String(text ?? '').trim())
        .filter(text => text !== '')
        .slice(0, 6);
    const user = [
        `已知网段：${nets.length === 0 ? '（无）' : nets.join('、')}（只接受这些段内的地址）`,
        `已知主机：${hosts.length === 0 ? '（无）' : hosts.join('、')}`,
        '待理解的原话：',
        ...lines.map(text => `- ${text}`),
        '输出格式：[{"alias":"原话里的写法","candidate":"地址或主机","port":"端口，没有就空","evidence":"逐字片段"}]',
    ].join('\n');
    return { system: SYSTEM, user };
}

/** 只取第一段 JSON 数组：模型偶尔会包 ```json 围栏或加一句前言。 */
function jsonArrayOf(text) {
    const value = String(text ?? '');
    const start = value.indexOf('[');
    const end = value.lastIndexOf(']');
    if (start < 0 || end <= start)
        return null;
    try {
        return JSON.parse(value.slice(start, end + 1));
    }
    catch {
        return null;
    }
}

/** * 校验并收窄模型的输出。四条硬条件，缺一条整条丢：
 * ① `evidence` 逐字出现在某一句原话里；② `alias` 出现在 `evidence` 里；
 * ③ `candidate` 落在已知网段内，或等于已知主机；④ 端口若是数字就在 1–65535。
 * 这一层是「模型说错也不会造成后果」的全部保障——不过就没候选，不是降级采用。
 */
export function parseProposals(raw, { sentences = [], nets = [], hosts = [], max = 6 } = {}) {
    const parsed = jsonArrayOf(raw);
    if (Array.isArray(parsed) === false)
        return [];
    const corpus = sentences.map(text => String(text ?? '')).filter(text => text !== '');
    const known = new Set(hosts.map(host => String(host ?? '').trim().toLowerCase()).filter(Boolean));
    const netList = nets.map(net => String(net ?? '').trim()).filter(Boolean);
    const inNet = (candidate) => {
        const matched = /^(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})$/.exec(candidate);
        if (matched === null)
            return false;
        const octets = [matched[1].split('.'), matched[2]].flat().map(Number);
        if (octets.some(octet => Number.isInteger(octet) === false || octet < 0 || octet > 255))
            return false;
        return netList.some(net => candidate.toLowerCase().startsWith(net.toLowerCase()));
    };
    const out = [];
    const seen = new Set();
    for (const item of parsed) {
        if (item === null || typeof item !== 'object')
            continue;
        const alias = String(item.alias ?? '').trim();
        const candidate = String(item.candidate ?? '').trim().toLowerCase();
        const evidence = String(item.evidence ?? '').trim();
        const port = String(item.port ?? '').trim();
        if (alias === '' || candidate === '' || evidence === '')
            continue;
        const hit = corpus.find(text => text.includes(evidence));
        if (hit === undefined)
            continue;
        if (evidence.toLowerCase().includes(alias.toLowerCase()) === false)
            continue;
        if (inNet(candidate) === false && known.has(candidate) === false)
            continue;
        if (port !== '' && (/^\d{1,5}$/.test(port) === false || Number(port) < 1 || Number(port) > 65535))
            continue;
        const key = `${alias}|${candidate}|${port}`;
        if (seen.has(key))
            continue;
        seen.add(key);
        out.push({ alias, candidate, port, evidence, sentence: hit });
        if (out.length >= max)
            break;
    }
    return out;
}

/** * 真正跑一次。返回 `ready`（有候选）／`none`（模型没给出可信候选）／`unable`（没跑成）。
 * `unable` 与 `none` 在调用方眼里是同一件事：没有候选，卡片不弹，命令照原档位走。
 */
export async function understandTask({ llm, session, config = {}, sentences = [], nets = [], hosts = [], signal, kit } = {}) {
    const started = Date.now();
    const lines = sentences
        .map(text => String(text ?? '').trim())
        .filter(text => shouldUnderstand(text))
        .slice(0, 6)
        .map(text => redactSecrets(text, []).slice(0, 400));
    if (lines.length === 0)
        return { status: 'none', proposals: [], durationMs: 0 };
    const route = resolveReviewRoute(config, session);
    if (route.error !== undefined)
        return { status: 'unable', proposals: [], reason: route.error, durationMs: 0 };
    const timeoutMs = Number(config.taskUnderstandTimeoutMs ?? 12_000);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error('understand-timeout')), timeoutMs);
    const onCallerAbort = () => controller.abort(signal?.reason ?? new Error('cancelled'));
    if (typeof signal?.addEventListener === 'function')
        signal.addEventListener('abort', onCallerAbort, { once: true });
    const model = `${route.provider}/${route.model}`;
    try {
        const { BlockAssembler, createUserMessage } = kit ?? await import('@deepseek-ai/dsh-llm');
        const prompt = buildUnderstandPrompt({ sentences: lines, nets, hosts });
        const prepared = await llm.prepareCall({
            provider: route.provider,
            model: route.model,
            maxTokens: Number(config.taskUnderstandMaxTokens ?? 400),
            temperature: 0,
        }, controller.signal);
        const assembler = new BlockAssembler();
        for await (const chunk of prepared.stream({
            ...prepared.config,
            messages: [createUserMessage({ content: [{ type: 'text', text: prompt.user }], source: 'auto-approval-frame' })],
            system: prompt.system,
            sessionId: session?.id,
            signal: controller.signal,
        })) {
            controller.signal.throwIfAborted();
            assembler.push(chunk);
        }
        controller.signal.throwIfAborted();
        const text = assembler.blocks()
            .filter(block => block.type === 'text')
            .map(block => block.text)
            .join(' ');
        const proposals = parseProposals(text, { sentences: lines, nets, hosts });
        return {
            status: proposals.length === 0 ? 'none' : 'ready',
            proposals,
            rawOutput: text.trim().slice(0, 300),
            model,
            durationMs: Date.now() - started,
        };
    }
    catch (error) {
        const reason = !controller.signal.aborted ? 'understand_unable'
            : signal?.aborted === true ? 'cancelled' : 'timeout';
        return {
            status: 'unable',
            proposals: [],
            reason,
            summary: String(error?.message ?? error).slice(0, 200),
            model,
            durationMs: Date.now() - started,
        };
    }
    finally {
        clearTimeout(timer);
        if (typeof signal?.removeEventListener === 'function')
            signal.removeEventListener('abort', onCallerAbort);
    }
}

// 高熵令牌：不依赖 `key=value` 上下文、也没有已知厂商前缀的裸随机串。
//
// 纯函数、无 IO。结果侧（`policy.js` 的 `matchRanges`）与台账侧（`sanitize.js` 的
// `redactSecrets`）都调这里——同一套判定、同一个区间，不存在第二份实现。
// 口径是「宁可漏，不误报」：形状先过硬门槛，再算熵；任何一条不过都不判。

export const ENTROPY_PRESET = 'high-entropy';
export const ENTROPY_LABEL = '高熵令牌';

const SEGMENT = /[A-Za-z0-9+/=_-]+/g;
const HEX_ONLY = /^[0-9a-fA-F]+$/;
const INTEGRITY = /^sha(?:1|256|384|512)-/;
const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const BOUNDARY_BEFORE_OR_AFTER = new Set(['.', ':', '\\', '~', '%']);
const BAD_LEAD = new Set(['/', '-', '_', '=']);
// 剥出赋值头之后，键名本身就成了判据：纯 hex 令牌与 md5／提交号在字符上一模一样，
// 分得开它们的只剩键名（`…_TOKEN=`／`…_SIG=` 是令牌，`GIT_COMMIT=`／`sha256=` 不是）。
const CREDENTIAL_KEY = /(?:token|key|secret|pass|pwd|auth|credential|sig)/i;

export const ENTROPY_MIN_LENGTH = 32;
export const ENTROPY_MAX_LENGTH = 512;
export const ENTROPY_THRESHOLD = 4.3;

/** 按字符频率算 bit/字符（Shannon）。 */
export function shannonEntropy(text) {
    const value = String(text ?? '');
    if (value === '')
        return 0;
    const counts = new Map();
    for (const ch of value)
        counts.set(ch, (counts.get(ch) ?? 0) + 1);
    let bits = 0;
    for (const count of counts.values()) {
        const p = count / value.length;
        bits -= p * Math.log2(p);
    }
    return bits;
}

/** 一段文本里的高熵令牌区间（`{from,to}`，区间＝令牌本体，不含两侧空格／引号）。 */
export function highEntropyRanges(text) {
    const source = String(text ?? '');
    if (source === '')
        return [];
    const out = [];
    const segment = new RegExp(SEGMENT.source, 'g');
    let found;
    while ((found = segment.exec(source)) !== null) {
        const candidate = found[0];
        // 1. 整词＋长度：>512 的段整段跳过，不切块（2MB 资产不能被切成几千段令牌）。
        if (candidate.length < ENTROPY_MIN_LENGTH || candidate.length > ENTROPY_MAX_LENGTH)
            continue;
        // 1.5 剥赋值头：`KEY=value` 里的 `KEY=` 不是令牌本体。`SEGMENT` 把 `=` 当段内字符
        // （base64 的尾 padding 要用它），于是 `Environment=PANEL_AGENT_TOKEN=<值>` 整行连成
        // 一个候选段——键名跟着进区间，结果侧铸出的 token 含键名，回写就把键名再写一遍。
        // 这与先前修 `credential-assign` 那处是同一病根：那边靠 `keyed/keep` 扣掉头长，
        // 熵行没有分组可扣，只能在这里剥。只在 `=` 后面还有字符、且最后一段键名是纯词形
        // （不含 base64 的 `+/`）时剥——`aGVsbG8=` 这种尾 padding 不动，`KEY=aGVsbG8=` 剥完
        // 长度不够会自己出局。
        let value = candidate;
        let from = found.index;
        let key = '';
        // 尾部的 `=` 是 base64 padding，不是赋值分隔符：先摘掉再找分隔符，
        // 否则 `KEY=aGVsbG8=` 的最后一个 `=` 落在末尾、判成「后面没字符」，整行照样连成一段。
        const trimmed = candidate.replace(/=+$/, '');
        const eq = trimmed.lastIndexOf('=');
        if (eq > 0 && eq < candidate.length - 1) {
            const head = trimmed.slice(0, eq);
            const tail = head.slice(head.lastIndexOf('=') + 1);
            if (tail.length >= 2 && /^[A-Za-z0-9_-]+$/.test(tail)) {
                key = tail;
                from += eq + 1;
                value = candidate.slice(eq + 1);
            }
        }
        // 剥完可能不够长（长键名＋短值）：这一支照长度门槛出局，不能拿整段的长度顶。
        if (value.length < ENTROPY_MIN_LENGTH || value.length > ENTROPY_MAX_LENGTH)
            continue;
        const to = from + value.length;
        // 2. 边界：紧邻的 `.` `:` `\` `~` `%`、段首的 `/ - _ =`、段内 `//` 都出局。
        if (BOUNDARY_BEFORE_OR_AFTER.has(source[from - 1]) || BOUNDARY_BEFORE_OR_AFTER.has(source[to]))
            continue;
        if (BAD_LEAD.has(value[0]) || value.includes('//'))
            continue;
        // 3. 纯 hex：md5／sha／git 提交号整类出局——**除非**前面剥出了凭据形键名。
        // 这一支必须排在形态判据之前：纯 hex 全是小写（或全大写），过不了「大小写各一」。
        // 16 个符号的熵上限是 4.0，也永远过不了 4.3 的门槛，所以这里不等熵直接判：
        // `PANEL_SIG=<64 位 hex>` 是令牌，`GIT_COMMIT=`／`sha256=` 不含这些词，仍出局。
        if (HEX_ONLY.test(value)) {
            if (key !== '' && CREDENTIAL_KEY.test(key) && value.length >= ENTROPY_MIN_LENGTH)
                out.push({ from, to });
            continue;
        }
        // 4. 形态：大写、小写、数字各至少一个。
        if (!/[A-Z]/.test(value) || !/[a-z]/.test(value) || !/[0-9]/.test(value))
            continue;
        // 5. 完整性串：package-lock 的 `integrity`。
        if (INTEGRITY.test(value))
            continue;
        // 6. data URI 的载荷。
        if (source.slice(Math.max(0, from - 16), from).includes('base64,'))
            continue;
        // 7. 熵门槛。
        if (shannonEntropy(value) < ENTROPY_THRESHOLD)
            continue;
        // 8. UUID 防回归（第 3 条已挡，显式列出）。
        if (UUID.test(value))
            continue;
        out.push({ from, to });
    }
    return out;
}

// 敏感形状的来源表与 token 的回收形状。
//
// 这里**不做规则匹配**：形状表被 `policy.js` 铺成「检测规则」里的预设行，命中与
// 动作都在那张表上判（一条实现、一个所有者）。本文件只留两件纯事：形状本身，以及
// 认得我们自己铸出的 token。
//
// token 必须确定性（同一明文永远同一串）：模型把 token 写进配置文件、我们在文件层
// 换回明文之后，模型回读该文件时同一段明文会再次脱成**同一个** token。用随机串的话
// 每一轮都生成新串——映射越积越多，回写与再脱敏互相对不上。

/** * 预设形状：`source` 就是页面上可以改的那段正则文本（`re:` 行）。
 * 正则匹配的是「这一行命中的**整段**」；`keyed`＋`keep` 说的是第一组是键名，
 * 下游按它决定键名的去留：结果侧只把值铸成 token（整段铸，回写会把键名一起写回），
 * 台账侧按组留下 `键名=***`。只想连键名一起遮就把正则写成不含分组的整段。
 */
export const DETECTOR_SHAPES = [
    { id: 'private-key', label: '私钥', source: String.raw`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{0,8192}?-----END [A-Z ]*PRIVATE KEY-----` },
    { id: 'jwt', label: 'JWT', source: String.raw`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{20,}\b` },
    { id: 'aws-key', label: 'AWS AccessKey', source: String.raw`\bAKIA[0-9A-Z]{16}\b` },
    { id: 'bearer', label: 'Bearer 令牌', source: String.raw`\bBearer\s+[A-Za-z0-9._~+/-]{8,}` },
    // 前缀族补齐——仍只有这一条（同一 id、同一匹配区间），不新增内置行。
    // 门槛：GitHub 8／GitLab 20／npm 30／Slack 8／Google 固定 35／Stripe restricted 20／
    // 1Password 服务账号 26／SendGrid 三段式 22+43。裸词与过短尾串一律不中（见 57-gap.md）。
    { id: 'api-key', label: '服务密钥', source: String.raw`\b(?:sk[-_][A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_-]{8,}|github_pat[-_][A-Za-z0-9_-]{8,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9_-]{30,}|xox[baprs][-_][A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{35}|rk_live_[0-9A-Za-z]{20,}|ops_[A-Za-z0-9]{26,}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b` },
    // 键名后允许一枚闭合引号：JSON／YAML 里是 `"password":"值"`，原写法要求键名后面直接跟冒号，
    // 于是最普通的一条 JSON 凭据形状根本不匹配（F07）。
    // 第一组留住「键名＋分隔符」：台账侧按组回填 `键名=***`（页面看得出遮了什么），
    // 结果侧按第一组之后开始铸 token——只遮值，回写才写不回键名。
    // 键名部分扩成「任意段拼前缀」——`aws_secret_access_key=`、`AWS_SECRET_ACCESS_KEY=`、
    // `client_secret:`、`DB_PASSWORD=` 这类复合键名此前全部漏遮（结果侧与台账侧同漏：`\b`
    // 卡在词首，`secret`／`password` 前面是下划线就够不着）。两条仍然共用同一条正则与同一个
    // 匹配范围；台账侧按第一组回填键名，结果侧从第一组之后铸 token。
    // 值这一半要求「像值」：要么带引号的字面量，要么含数字的裸值；纯标识符、点链、调用一律不算。
    // 老写法取 `[^\s"']{6,}`，于是 `password = prompt(`、`password: password`、
    // `PASSWORD: CREDUI_FLAGS_…`、`password: password.to_string()` 这些**代码**全被当成凭据遮掉，
    // 模型拿到的是占位符、看不到自己在读写什么。凭据判定的成本是「看不清」，宁可漏掉纯字母裸值
    // （那类通常也走引号形），也不能把标识符当秘密。
    // 引号那一支此前没有任何形状否决，于是源码里 `token: '.docker'` 这种「字段名恰好叫
    // token、值是路径」的写法被当成凭据铸成条目，反过来把 `~/.docker`、`~/.qoder` 这些段在后续
    // 输出里全遮成占位符——遮掉的是**路径**，模型就读不出自己在碰哪棵树。路径形状不算值：
    // 以 `.`／`~`／`/` 开头、盘符开头（`C:\`）、或「≥2 段纯字母的斜杠路径」（`appdata/roaming/gcloud`）。
    // 第三条只认「每段只有字母与点划线」：值里一出现数字就不再算路径（`abc/def123` 照旧遮），
    // 带斜杠的 base64 大多带数字或 `+`，也不会被这条放过。
    { id: 'credential-assign', label: '凭据赋值', keyed: true, keep: 1, source: String.raw`\b((?:[A-Za-z0-9]+[_-])*(?:password|passwd|pwd|secret|token|api[_-]?key|(?:secret|private|access|client|auth|account|master|encryption|signing|session)[_-]?key)["']?\s*[:=]\s*)(?!(?:["'][.~/]|["'][A-Za-z]:[/\\]|["'][a-z._-]+(?:[/\\][a-z._-]+)+["']))(?:["'][^"'\s]{6,}["']|(?![A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+)(?=[^\s"']*\d)[^\s"'(){}\[\],;]{6,})` },
    // 这条此前没有长度上界，`[a-z0-9+.-]*` 在每个词首都把整段重扫一遍找 `://`，
    // 无空白的超长串（base64／压缩日志／smali）上是二次方：实测 16KB 38 ms、256KB 13.7 s、
    // 512KB 44.7 s、1MB 两分钟跑不完。它跑在宿主进程里、扫的是每次工具输出，一卡就把所有会话
    // 的流一起按住（界面把最后一个 token 反复画出来，看着像死循环）。所以给三段都加上界：
    // 协议名 ≤32、用户段与口令段各 ≤256。超长的按「看不透」交给下游，不在这里硬扫——
    // 真连接串的口令没有几百字符的，超长的是数据不是连接串。
    { id: 'connection-string', label: '连接串', source: String.raw`(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]{0,31}:\/\/[^/\s?#]{1,256}:[^/\s?#]{1,256}@` },
    // 真存在的姓名／邮箱这一格定死要按敏感。
    // 邮箱按常用文法（本地段＋域名段，顶级域至少两字母）；身份证号只认 18 位现行证，
    // 且要求中间那段是「世纪＋月＋日」——纯 18 位数字（订单号、时间戳串）不遮。15 位旧证不覆盖。
    // 本地段与域名段加上界（RFC 5321：本地段 ≤64、域名标签 ≤63、≤8 级），并把 `\b`
    // 换成后顾断言「前一个字符不在本类里」。老写法 `[A-Za-z0-9._%+-]+` 把 `+`／`-`／`.` 收进类里，
    // 一段无空白的 base64 或 `a.b.c.d.` 长串能被整段吃下再回溯找 `@`，是二次方：
    // 实测 256KB 25 秒、`a.b.c.d.` 形态 172 ms；加上界＋后顾后同一文本 2 ms 级。
    { id: 'email', label: '邮箱', source: String.raw`(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,7}\.[A-Za-z]{2,24}\b` },
    { id: 'cn-id-card', label: '身份证号', source: String.raw`\b\d{6}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b` },
];

// 保留域不是邮箱：MHTML 的合成 origin 与 RFC 保留 TLD 都不该占掉一条邮箱遮罩。
const RESERVED_EMAIL_DOMAIN = /^(?:mhtml\.blink|localhost)$/i;
const RESERVED_EMAIL_TLD = /^(?:invalid|test|localhost|example|local)$/i;
// RFC 2606 写死的文档保留域名：`example.com`／`.net`／`.org` 及其子域是给示例用的，
// 顶级域是 com／net／org，只看 TLD 抓不到（`you@example.com` 就是这么漏过去的）。
const RESERVED_EMAIL_SECOND_LEVEL = /^(?:[a-z0-9-]+\.)*example\.(?:com|net|org)$/i;
export function isReservedEmail(value) {
    const text = String(value ?? '');
    const at = text.lastIndexOf('@');
    if (at === -1)
        return false;
    const domain = text.slice(at + 1).trim().replace(/[)\]}>.,;:!?]+$/, '').toLowerCase();
    if (domain === '')
        return false;
    if (RESERVED_EMAIL_DOMAIN.test(domain) || RESERVED_EMAIL_SECOND_LEVEL.test(domain))
        return true;
    return RESERVED_EMAIL_TLD.test(domain.split('.').pop() ?? '');
}

// 设备 CLI 的凭据位：`password [simple|cipher|irreversible-cipher|hash] <值>`。
// 返回**值的区间**，关键字和限定词留在原地；`<占位符>`／已铸 token 不算值。
const DEVICE_CREDENTIAL = /\b(password|passwd)\s+(irreversible-cipher|simple|cipher|hash)\s+("[^"\r\n]*"|'[^'\r\n]*'|(?![<\[])[^\s"']+)/gi;
const DEVICE_KEYWORD = /\b(password|passwd)\s+(irreversible-cipher|simple|cipher|hash)\b/gi;
const CREDENTIAL_KEY = /\b(?:password|passwd|pwd|secret|token|api[_-]?key|(?:secret|private|access|client|auth|account|master|encryption|signing|session)[_-]?key)\b(?=\s*["']?\s*[:=])/gi;

function deviceCredentialParts(text) {
    const source = String(text ?? '');
    const values = [];
    const keywords = [];
    if (source === '')
        return { values, keywords };
    for (const match of source.matchAll(DEVICE_CREDENTIAL)) {
        keywords.push({ from: match.index, to: match.index + match[1].length });
        const at = match.index + match[0].indexOf(match[2], match[1].length);
        keywords.push({ from: at, to: at + match[2].length });
        const token = match[3] ?? '';
        const value = token.replace(/^["']|["']$/g, '');
        if (value === '' || /^[=:]/.test(value) || /^<.*>$/.test(value)
            || /^\[\[SEC-/.test(value) || /^(?:irreversible-cipher|simple|cipher|hash)$/i.test(value))
            continue;
        const from = match.index + match[0].length - token.length;
        values.push({ from, to: match.index + match[0].length });
    }
    return { values, keywords };
}

export function deviceCredentialRanges(text) {
    return deviceCredentialParts(text).values;
}

/** 命令里“关键字/键名”的位置：已登记明文落在这些位置时不遮（值才遮）。 */
export function keywordRanges(text) {
    const source = String(text ?? '');
    const out = deviceCredentialParts(source).keywords.slice();
    if (source === '')
        return out;
    for (const match of source.matchAll(CREDENTIAL_KEY))
        out.push({ from: match.index, to: match.index + match[0].length });
    for (const match of source.matchAll(DEVICE_KEYWORD)) {
        // 已经由上面按完整文法收过的关键字不重复；这里只补 `<占位符>` 等没匹配到值的情况。
        if (!out.some(range => range.from === match.index && range.to === match.index + match[1].length))
            out.push({ from: match.index, to: match.index + match[1].length });
        const at = match.index + match[0].indexOf(match[2], match[1].length);
        if (!out.some(range => range.from === at && range.to === at + match[2].length))
            out.push({ from: at, to: at + match[2].length });
    }
    return out;
}

// `[[SEC-<12 hex>]]`：12 位＝48 bit，碰撞概率可忽略；方括号成对出现，回收时一眼定位。
// token 的语法**只有这一处定义**（`vault.js` 造它、认它、换回明文都 import 本常量），
// 别处再写一遍正则字面量＝第二个所有者，将来改长度一定漏改一处。
export const TOKEN_PATTERN = /\[\[SEC-[0-9a-f]{12}\]\]/g;

// 占位符不是秘密：配置模板里 `access_key_secret = "[$Access_Key_Secret]"` 与
// 真值 `access_key_secret = "Abc123Xyz789"` 在文本上一个形状——键名像凭据、等号、
// 值不短且无空格。正则层分不出来，只能在命中之后再看一眼值本身。
// 判定一律**整段**：每个分支都要求括号／引号把整段包住，不做部分匹配——否则真值
// 前后各加一枚括号就能过（这个口子是形态豁免的固有代价，尽量收窄而不是否认）。
const PLACEHOLDER_WORDS = /^(?:changeme|change[_-]?me|placeholder|your[_-]?(?:token|key|secret|password|api[_-]?key)|redacted|dummy|todo|fixme|none|null|undefined|example|sample)$/i;
// 「往这儿填」的写法：`your-key-here`、`sk-your-key-here`、`YOUR_TOKEN_GOES_HERE`。
// 与上一条分开：那一条要求整段就是这个词，这一条允许带厂商前缀与 `-here`／`-goes-here` 的尾巴。
// 为什么不把 `changeme123` 也并进来：初始密码真的就是它——「一串字母加数字」这种初始密码
// 在真实环境里存在，把它当占位符等于放过一条真凭据；误报的代价是看不清，漏遮的代价是泄出去。
const PLACEHOLDER_HINT = /^(?:[a-z]{2,10}[-_])?your[_-]?(?:token|key|secret|password|api[_-]?key|access[_-]?key)(?:[_-](?:here|goes[_-]here))?$/i;

/** 像随机串（大小写＋数字混排且够长）：这种包在括号里也不当占位符。 */
function looksRandom(text) {
    if (text.length < 16)
        return false;
    return /[A-Z]/.test(text) && /[a-z]/.test(text) && /[0-9]/.test(text);
}

/** 这段值是不是「请在此填写」的写法。调用方答是，就把这条命中从区间里剔掉。 */
export function isPlaceholderValue(value) {
    let text = String(value ?? '').trim().replace(/^["']|["']$/g, '').trim();
    if (text === '')
        return false;
    // 已铸成 token：盘上本来就该是它，回写时换回明文。
    TOKEN_PATTERN.lastIndex = 0;
    if (TOKEN_PATTERN.test(text)) {
        TOKEN_PATTERN.lastIndex = 0;
        return true;
    }
    // 整段星号／x，或值里出现四个以上连续 X：`xxx`、`AKIA` 后接十六个 X 这类模板占位。
    if (/^\*{3,}$/.test(text) || /^[xX]{3,}$/.test(text) || /[Xx]{4,}/.test(text))
        return true;
    if (/^\$\{[^}]{1,60}\}$/.test(text) || /^\{\{[^}]{1,60}\}\}$/.test(text) || /^%[A-Za-z0-9_]{1,40}%$/.test(text))
        return true;
    if (/^<[^<>]{1,60}>$/.test(text) || /^\[[^[\]]{1,40}\]$/.test(text))
        return looksRandom(text.slice(1, -1)) === false;
    return PLACEHOLDER_WORDS.test(text) || PLACEHOLDER_HINT.test(text);
}

/**
 * 形状对上之后再看一眼：这段到底是不是秘密。
 *
 * 这个判据只有一份，因为两侧都必须遮同样的东西——`policy.js` 的 `scanSensitive`（判定侧，
 * 决定遮不遮、拦不拦）与 `sanitize.js` 的 `redactSecrets`（结果侧／台账侧，纯替换）共用它。
 * 早先这段逻辑只写在判定侧，于是「判定放过、台账照遮」：示例 AccessKey 被判成不敏感，
 * 台账里却还是 `[已遮罩:aws-key]`，两边对不上，谁也说不清哪边是对的。
 *
 * `piece` 是**要遮的那一节**（`keyed` 行调用方已经去掉键名，交进来的是值）；
 * `context.before` 是命中点前面一小段（认 `password:` 这类键名用），
 * `context.after` 是命中点后面一小段（认 scp 形远端地址用）。
 * 返回 true ＝ 这段不是秘密，别遮、别铸、别拦。
 */
export function isShapeNoise(shapeId, piece, context = {}) {
    const text = String(piece ?? '');
    const before = String(context.before ?? '');
    const after = String(context.after ?? '');
    if (text === '')
        return false;
    switch (shapeId) {
        case 'email':
            // 保留域（MHTML 合成 origin、RFC 2606 文档域）不是邮箱。
            if (isReservedEmail(text))
                return true;
            // `<user>@<host>:owner/repo.git` 这种 scp 形远端地址不是邮箱：命中段后面紧跟「:路径」时不算。
            // 冒号后必须字母开头——`:5432/app` 是端口加路径，不能因此把真邮箱判掉。
            return /^:[A-Za-z][\w.~-]*\/[\w.~/-]+/.test(after);
        case 'aws-key':
            // AWS 官方文档里所有示例 key 都以 EXAMPLE 结尾；真 key 的十六位是随机的，撞不出这个词。
            return /EXAMPLE$/.test(text);
        case 'api-key':
            // 文档里的服务密钥占位（`ghp_xxxxxxxx…`、`sk-****`）。
            return isPlaceholderValue(text);
        case 'cn-id-card':
            // 末位是校验码：编出来的号过不了，真证必然过。
            return isIdCardChecksumOk(text) === false;
        case 'credential-assign': {
            // 键名与等号都对，值却是 `[$Access_Key_Secret]`／`<YOUR_KEY>` 这种「请在此填写」。
            if (isPlaceholderValue(text))
                return true;
            // 值是个绝对路径（`pwd: /home/user2`）：路径不是密码。
            if (/^(?:\/|~\/)/.test(text))
                return true;
            // 纯数字的值（`token: 13539.0`、`auth_key: 1234567890`）是配置里的数，不是凭据。
            // 唯独 password／passwd／pwd 三个键保留：初始密码就是一串数字的情形真实存在，
            // 为少几条误报而放过一条真密码，这个交换不划算（初始密码真是一串数字的情形存在）。
            const bare = text.replace(/^["']|["']$/g, '').trim();
            if (/^\d+(?:\.\d+)?$/.test(bare))
                return /(?:password|passwd|pwd)["'`]?\s*[:=]\s*$/i.test(before) === false;
            return false;
        }
        default:
            return false;
    }
}

/**
 * 18 位身份证的校验位（GB 11643-1999）：末位对不上就是编出来的号。
 * 真证必然过这一关，所以这条只砍误报、不砍真值——文档与测试里那串
 * `110101199001011234` 就过不了（算出来该是 7，写的是 4）。
 */
export function isIdCardChecksumOk(value) {
    const text = String(value ?? '').trim().toUpperCase();
    if (!/^\d{17}[\dX]$/.test(text))
        return false;
    const weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const codes = '10X98765432';
    let sum = 0;
    for (let at = 0; at < 17; at += 1)
        sum += Number(text[at]) * weights[at];
    return codes[sum % 11] === text[17];
}


// L1 grant：把事实命中整理成「哪一行、哪一格是什么档」，喂给有序表；表决定之后，
// 这里不再拿同一路径上的其它命中行二次改判（那一步已删）。
// state 这里先给初值 auto；终局状态由裁判层的表结论在 ladder.js 收口：问人＝confirm；拒绝＝deny。
// 行说人工就不叫模型；行说 AI 就是模型真裁决（`mode=auto` 时 allow 才放行）。
import { normalizePath, segmentsOf, basenameOf, isWithin } from './paths.js';
import { DESTROY_ROWS, ELEVATED_ROWS, matchPath, opOf } from './policy.js';
import { neverReasonsFor } from './facts.js';

// A delete flag the frame cannot interpret is a delete whose real operand set
// is unknown (`--files0-from list` reads paths from a file, `-i` waits on a
// terminal), so it may be reviewed but never auto-released.
// 只认短选项簇（-rf／-R）：不锚定时 --files0-from 里的 "-from" 也会被当成递归标志。
const RECURSIVE_FLAG = /^-[a-zA-Z]*[rR][a-zA-Z]*$/;
const KNOWN_DELETE_FLAGS = new Set(['-', '--', '-f', '-v', '--force', '--verbose']);
// 删除族的短选项按**字母**读，不按整词登记。`-rf` 是一个词（词法层没空格就不会拆开），
// 但它的意思是 r＋f 两个开关；人读命令就是逐字母拼的，代码也该这么读。
// 只登记字母 ⇒ 组合不需要单独开条目，`-fr`／`-Rf`／`-rfv` 自动认得，不会漏一个补一个。
// 删除族（rm／rmdir）没有会吃后面值的字母，逐字母读无歧义。
// r／R 递归、f 强制、i 逐条确认、I 一次确认、d 删空目录、v 列过程。
const DELETE_SHORT_LETTERS = new Set(['r', 'R', 'f', 'i', 'I', 'd', 'v']);
const DELETE_LONG_FLAGS = new Set(['--force', '--verbose', '--recursive', '--dir',
    '--interactive', '--one-file-system', '--no-preserve-root', '--preserve-root']);
const isKnownDeleteFlag = flag => {
    if (KNOWN_DELETE_FLAGS.has(flag) || DELETE_LONG_FLAGS.has(flag))
        return true;
    // 单横杠、非长选项、长度大于 1 ⇒ 短选项簇，逐字母查。'--' 与 '-' 已在上面的集合里。
    if (/^-[^-]/.test(flag))
        return [...flag.slice(1)].every(letter => DELETE_SHORT_LETTERS.has(letter));
    return false;
};

// 必问名单已撤：理由码名字不再参与判定，状态只看命中那一格的档位（见 grantFor 收口）。
// 保留一句说明，免得后来人以为漏了东西——「哪些要问人」现在只有表一个来源。

const ELEVATED_BY_PROGRAM = new Map(ELEVATED_ROWS
    .filter(row => row.program !== undefined)
    .map(row => [row.program.toLowerCase(), row.preset]));

/** 提权／销毁类命令：一行一个程序；历史改写按 git push --force 一行。 */
function elevatedReasonOf(segment) {
    // 按**动作**而不是按程序名拉高：`reg query` 在事实层已经是读（F12），
    // 这里再按程序名命中就把只读的子命令也拖进提权族。
    if (!['privilege', 'destroy', 'exec'].includes(segment.opClass))
        return segment.opClass === 'history-rewrite' ? 'elevated:git-push-force' : undefined;
    const program = String(segment.program ?? '').split(/[\\/]/).pop().toLowerCase().replace(/\.exe$/, '');
    const byProgram = ELEVATED_BY_PROGRAM.get(program);
    if (byProgram !== undefined)
        return byProgram;
    if (segment.opClass === 'history-rewrite')
        return 'elevated:git-push-force';
    return undefined;
}

const DESTROY_BY_PROGRAM = new Map(DESTROY_ROWS
    .flatMap(row => (row.programs ?? []).map(program => [program.toLowerCase(), row.preset])));

/** 这一段如果是在销毁**本机以外**的东西（云／IaC／集群／库表／容器产物／账号），返回它的硬闸行名。 */
function destroyReasonOf(segment) {
    const program = String(segment.program ?? '').split(/[\\/]/).pop().toLowerCase().replace(/\.exe$/, '');
    const preset = DESTROY_BY_PROGRAM.get(program);
    if (preset === undefined)
        return undefined;
    const row = DESTROY_ROWS.find(item => item.preset === preset);
    const words = (segment.words ?? []).map(word => String(word).toLowerCase());
    const flags = (segment.flags ?? []).map(flag => String(flag).toLowerCase());
    const text = (segment.words ?? []).map(word => String(word)).join(' ');
    // 命中形状四选一；只有程序名的行（`userdel`）＝程序本身就是删除动作，不看参数。
    if (row.verbs === undefined && row.flags === undefined && row.statements === undefined
        && row.pairs === undefined)
        return preset;
    if (row.verbs !== undefined && words.some(word => row.verbs.includes(word)))
        return preset;
    if (row.flags !== undefined && flags.some(flag => row.flags.includes(flag)))
        return preset;
    if (row.pairs !== undefined && row.pairs.some(pair => pair.every(word => words.includes(word))))
        return preset;
    if (row.statements !== undefined && row.statements.test(text))
        return preset;
    return undefined;
}

function disposabilityFacts(facts) {
    const deletes = facts.targets.filter(target => target.opClass === 'delete' || target.opClass === 'destroy');
    if (deletes.length === 0)
        return undefined;
    return deletes.map((target) => {
        if (target.dynamic === true) {
            const label = target.areaHit === 'outside' ? '区外'
                : target.areaHit === 'workspace' ? '工作区'
                    : target.areaHit === 'trusted' ? '授权根'
                        : target.areaHit === 'dsh-open' ? '宿主状态树开口'
                            : '区未知';
            const basis = String(target.areaBasis ?? '');
            return `${target.input} (${label}，后缀展开未定${basis === '' ? '' : `；${basis}`})`;
        }
        const git = target.gitState === undefined ? '' : `, ${target.gitState}`;
        return `${target.path} (${target.kind}, ${target.bytes ?? '?'} B, ${target.rootHit}${git})`;
    }).join('; ');
}

const PUBLISH_PROGRAMS = new Set(['docker', 'podman', 'nerdctl', 'npm', 'pnpm', 'yarn', 'bun', 'cargo', 'twine', 'gh']);

/** 这一段如果是在发布／推送，返回它的目标（远端＋分支）；不是就返回 undefined。 */
function publishTargetOf(segment) {
    const program = String(segment.program ?? '').split(/[\\/]/).pop().toLowerCase().replace(/\.exe$/, '');
    const words = (segment.words ?? []).map(word => String(word));
    // `operands` 里带着子命令本身（`push`／`publish`），先剥掉再谈远端与分支。
    const operands = (segment.operands ?? []).map(word => String(word))
        .filter(word => !word.startsWith('-') && !['push', 'publish', 'upload'].includes(word.toLowerCase()));
    if (program === 'git') {
        if (!words.includes('push'))
            return undefined;
        return { remote: (operands[0] ?? '').toLowerCase(), branch: (operands[1] ?? '').toLowerCase() };
    }
    if (PUBLISH_PROGRAMS.has(program) && (words.includes('push') || words.includes('publish') || words.includes('upload')))
        return { remote: (operands[0] ?? '').toLowerCase(), branch: '' };
    return undefined;
}

/** * 授权面覆盖不覆盖这次发布：目标要对得上，且没有任何一条排除句点到它。
 * 覆盖 ⇒ 外传行从「人工」降成「交模型」——**不是直接放行**：模型仍可因别的理由拒绝。
 */
function publishAuthorized(segment, authorization) {
    const target = publishTargetOf(segment);
    if (target === undefined)
        return false;
    // 判据 2：**撤销当场作废**。`revokeSeq` 是最后一条撤销句在意图序列里的位置
    // （-1＝没撤销），只有它之后签的发布授权才算数；不带 `seq` 的条目按「撤销前」处理，fail-closed。
    const revokeSeq = Number(authorization?.revokeSeq ?? -1);
    const signedAfterRevoke = entry => Number(entry?.seq ?? -1) > revokeSeq;
    // 判据 3：**一次性**。同一个远端＋分支成功用过一次就不再授权（记账在调用方，这里只读）。
    const consumed = Array.isArray(authorization?.consumed) ? authorization.consumed : [];
    const alreadyUsed = entry => consumed.some(row => (typeof row === 'string'
        ? row === `${entry.remote}|${entry.branch}`
        : row?.remote === entry.remote && row?.branch === entry.branch));
    const excluded = (authorization?.excludes ?? []).some((text) => {
        const value = String(text ?? '').toLowerCase();
        if (!/(推|推送|发布|publish|deploy)/i.test(value))
            return false;
        if (target.remote !== '' && !value.includes(target.remote))
            return false;
        if (target.branch !== '' && !value.includes(target.branch))
            return false;
        return true;
    });
    if (excluded)
        return false;
    return (authorization?.publish ?? []).some(entry =>
        signedAfterRevoke(entry)
        && alreadyUsed(entry) === false
        && (entry.remote === '' || entry.remote === target.remote)
        // B09 的「空 branch 匹配多分支」：空只配空（docker／npm 这类本来没有分支），
        // 想要覆盖全部得显式写 `remote/*`（publishTargetsOf 把 `*` 当通配）。
        && (entry.branch === target.branch || entry.branch === '*'));
}

/**
 * 范围比对（机械，不调模型）：这次要动的主机与路径，是否都落在用户点名的那一格里。
 * 返回 `inside`／`outside`／`unknown`／`no-host`／`no-target`。
 * `inside` 才有资格进合取；`outside` 与 `unknown` 一律回问人——
 * 「你让它删这个」和「它顺手多删一片」的差别就挡在这一格。
 * 路径比对的语义：目标的每一处都要在某个授权路径之下（相等也算），任一处超出去即 `outside`。
 * 光点了机器、没点路径 ⇒ 整台机器都算授权域；点了路径但这次目标抽不出 ⇒ `unknown`，不猜。
 */
export function authorizationScopeOf(facts, authorization) {
    const named = new Set((authorization?.hosts ?? [])
        .map(host => String(host ?? '').toLowerCase()).filter(Boolean));
    if (named.size === 0)
        return 'no-host';
    const hosts = (facts?.remoteHosts ?? [])
        .map(host => String(host ?? '').toLowerCase()).filter(Boolean);
    // 出网但主机抽不出来（`ssh "$H" …`）：这是"主机不明"，不是"没主机"，不能当成通过。
    const remoteish = (facts?.segments ?? []).some(segment => segment.remote === true);
    if (hosts.length === 0 && remoteish)
        return 'unknown';
    // 主机词本身是变量／通配（事实层把它原样记成 `$h`）：运行时才知道打哪台，算不明。
    if (hosts.some(host => /[$`*?]/.test(host)))
        return 'unknown';
    if (hosts.length > 0 && hosts.some(host => named.has(host) === false))
        return 'outside';
    const scope = (authorization?.resources ?? [])
        .map(path => String(path ?? '')).filter(Boolean);
    if (scope.length === 0) {
        // 点了机器、这次也打那台 ⇒ 整台都算授权域；本机命令没被点名覆盖 ⇒ 不明，不猜。
        return hosts.length > 0 ? 'inside' : 'unknown';
    }
    // 远端命令的落点在本机盘上不存在，不能拿去套本地根（那条会得出"区外"的假结论）。
    // 有远端落点时只比远端路径；没有远端落点（纯本机命令）才比本机 targets。
    const remotePaths = (facts?.remoteTargets ?? [])
        .map(target => String(target?.path ?? '')).filter(Boolean);
    const localPaths = (facts?.targets ?? [])
        .map(target => String(target?.path ?? '')).filter(Boolean);
    const paths = remotePaths.length > 0 ? remotePaths : localPaths;
    if (paths.length === 0)
        return 'unknown';
    const within = remotePaths.length > 0 ? withinRemotePath : (root, path) => isWithin(root, path);
    return paths.every(path => scope.some(root => within(root, path)))
        ? 'inside' : 'outside';
}

/** 远端路径的包含判定：纯字符串、按 `/` 归一、到分隔符为止。
 *  不碰本机的盘符与大小写规则——远端是别的机器，拿 Windows 的路径 API 去比是两回事。
 *  `/opt/vllm` 包含 `/opt/vllm/old`；`/opt/vllmx` 不算包含（边界按分隔符，不按字面前缀）。 */
function withinRemotePath(root, path) {
    const norm = value => {
        const text = String(value ?? '').replace(/\\/g, '/');
        const trimmed = text.length > 1 ? text.replace(/\/+$/, '') : text;
        return trimmed === '' ? '/' : trimmed;
    };
    const base = norm(root);
    const target = norm(path);
    if (target === base)
        return true;
    return target.startsWith(base === '/' ? '/' : `${base}/`);
}

/** * Facts → 命中表＋授权档位。所有命中行都进表；每条理由也都按该行**当前的档位**
 * 记账（台账要能复盘「哪一行在场、它是什么档」）。
 * 判定只走表：表内按行序先命中即停，表间取最严；表把这一档交给 AI 之后，
 * `walkLadder` 把 state 落成 auto，不再让同路径的其它命中行事后否决。
 * `floor` 是预设行的当前档位（`policy.floorActions`）：行被改成 `ai`／`release`／停用，
 * 这一格就照实记；`state` 只回答 AI 能不能放行，不再替表改判。
 */
export function grantFor(facts, roots, floor = new Map(), authorization = null, downgradable = new Set()) {
    // 文件面的预设行按操作给档位（{read,write,delete}）；其余平面是一个字符串。
    const actionOf = (reason, op = 'write') => {
        const entry = floor.get(reason) ?? 'ask';
        return typeof entry === 'string' ? entry : (entry[op] ?? 'ask');
    };
    const opOfTarget = target => opOf(target.opClass) ?? 'write';
    // 事实命中表：preset → { op: 是否表态 }。只记「碰到了谁」，档位一律回规则表当前行取。
    const hits = new Map();
    // F03：同一份命中还要落到**产生它的那个作用项**上。只留全调用的并集，会让
    // `release echo` 替同一条命令里的 `node 脚本` 作主、让 `.ssh` 的豁免替 `.aws` 说话。
    const segmentScopes = facts.segments.map(() => new Map());
    const targetScopes = facts.targets.map(() => new Map());
    const put = (map, reason, op, marked) => {
        const entry = map.get(reason) ?? {};
        if (entry[op] !== true)
            entry[op] = marked === true;
        map.set(reason, entry);
    };
    const record = (reason, op, scopes) => {
        put(hits, reason, op, true);
        for (const scope of scopes ?? [])
            put(scope, reason, op, true);
    };
    const keep = (reason, op = 'write', scopes) => {
        const action = actionOf(reason, op);
        // `off`＝这一行被停用；`''`＝这一行对该操作不表态（读类就靠它不再拉高）。
        // 两种都不算命中：命中了就等于在有序表里占一格，不表态的行不该占。
        if (action === 'off' || action === '')
            return false;
        record(reason, op, scopes);
        // 所有表态的行都成为理由标签；是问人、交模型还是放行，由裁判层读表决定。
        return true;
    };
    const reasons = new Set();
    // 只记「落在哪」不记档位：记账理由（`recursive-delete`）靠它在卡上给引文，
    // 但档位归表——在这里写档位就等于代码替表判了一次。
    const recordWhere = (reason, op, scopes) => {
        for (const scope of scopes ?? [])
            put(scope, reason, op, false);
    };
    // 一个文件目标既算在自己头上，也算给它所属那一段的补充意见。
    const scopesOfTarget = index => {
        const scopes = [targetScopes[index]];
        const at = facts.targets[index].segmentIndex;
        if (typeof at === 'number' && segmentScopes[at] !== undefined)
            scopes.push(segmentScopes[at]);
        return scopes;
    };
    /** * 一行外传／上行预设的落点：**照表**。表说人工就问人，表说交模型就交模型。
     * 降档不在这里做——「你点了这台」不足以单独降一档，还得「这一行在表上可降档」且
     * 「路径也在范围内」；那三条的合取只在下面那一格做（合取三问），一处实现。
     * 目的地是哪一类（公网／判不出）**不再由这里加档**：那两行已删，加不加档就是这一行
     * 自己的格位。这里只记这一行自己说过的话。
     */
    const riseByDestination = (preset, indexes) => {
        const scopes = indexes.map(index => segmentScopes[index]);
        if (keep(preset, 'write', scopes))
            reasons.add(preset);
    };
    for (const [index, target] of facts.targets.entries()) {
        const scopes = scopesOfTarget(index);
        // 动态目标（`$X`／`$(…)`）没有路径可匹配，跳过；「操作数是动态的」
        // 那行条目之后，这里不再替它造理由——它落哪一档由表里的行说，没人接就默认交模型。
        if (target.dynamic === true)
            continue;
        // 一条目标上的**全部**理由都要进表（A04）：目录理由先返回就吃掉同一路径的
        // 私钥／密码理由，只把 `.ssh` 目录行调成允许时，私钥那条就再没机会说话。
        // 以前这里还叠了两层"具体压泛化"——具体文件行或子树行一表态就把泛化目录行整个
        // 剔出理由集（deny 还特例永不被剔）。那是在替一张没排好的表打补丁：出厂表已按
        // 「范围从小到大」重排，窄行天然排在宽行之前，谁说话由行序定，这里不再挑掉任何理由。
        // 候选走**全集**（`all`）：`~/.dsh/skills/x` 上同时按 `docs-subtree-read` 与
        // `credential-dir:dsh` 进表，行序把它们排开——豁免行在前，先命中即停。
        // 但拉高 grant 状态仍按旧语义（豁免命中即替代）取：`reasons`／`state` 是机械下界，
        // 不该因为一次「读说明书」被记成 never（那是旧行为，改了会连带否决 AI 的释放权）。
        const neverList = neverReasonsFor(target, roots, true);
        const raised = new Set(neverReasonsFor(target, roots));
        const op = opOfTarget(target);
        for (const never of neverList) {
            if (!keep(never, op, scopes))
                continue;
            if (raised.has(never))
                reasons.add(never);
        }
    }
    // 「看不全」不再当一条理由：看不见就是看不见，交给证据面如实标
    // `unknowns`，由"没有行接住 ⇒ 默认交模型"兜，不在这里替自己加一档。
    if (facts.opaque && keep('opaque-command', 'write',
        facts.segments.map((segment, index) => segment.opaque === true ? segmentScopes[index] : undefined)
            .filter(Boolean)))
        reasons.add('opaque-command');
    // A2：「已证明只读」「会话内部工具」连同它们的反面都是表里的行——事实层只举证，
    // 档位、顺序、停用归这张表（此前它们是判定链末尾写死的免检分支，页面上改不动）。
    // 举证也按段记：`cat 说明书 && node 脚本` 只有前一段举得出证，后一段没有行替它说话。
    const downloadScopes = [];
    const remoteReadScopes = [];
    const exfilHits = [];
    for (const [index, segment] of facts.segments.entries()) {
        const scopes = [segmentScopes[index]];
        if (segment.opClass === 'read')
            keep(segment.readProof?.proven === true ? 'proven-read' : 'unproven-read', 'write', scopes);
        else if (segment.opClass === 'internal')
            keep('internal-only', 'write', scopes);
        // A10：方向只决定这一段是下载还是无载荷查询（这两族仍由内部行给档）。
        // 上行传内容与远端执行不在这里记档——它们的档位归网络面那几行，
        // 按目的地与方向格表态；无主机时由末位「判不出」行表态。
        if (segment.remote === true || (segment.hosts ?? []).length > 0) {
            const direction = segment.remoteDirection || 'remote';
            if (direction === 'download')
                downloadScopes.push(segmentScopes[index]);
            else if (direction === 'remote-read')
                remoteReadScopes.push(segmentScopes[index]);
        }
        for (const preset of segment.exfil ?? [])
            exfilHits.push({ preset, index });
        const elevated = elevatedReasonOf(segment);
        if (elevated !== undefined && keep(elevated, 'write', scopes))
            reasons.add(elevated);
        // 补充：本机以外的破坏族也进同一份命中表；命令行由事实层的 factActionOf 加严成 ask。
        const destroyed = destroyReasonOf(segment);
        if (destroyed !== undefined && keep(destroyed, 'write', scopes))
            reasons.add(destroyed);
        if (segment.opClass === 'other' && !facts.isShell) {
            const reason = facts.isMcp === true ? 'mcp-tool' : 'unclassified-tool';
            if (keep(reason, 'write', scopes))
                reasons.add(reason);
        }
        // 删除理由只看**真正执行删除的那个程序**的参数：`-exec` 的内层程序是一条独立的段，
        // 它自己的旗标在那一段上记账；外层命令（find 的树表达式 `-type`／`-exec`）不套删除白名单。
        const isFind = String(segment.program ?? '').split(/[\\/]/).pop().toLowerCase() === 'find';
        // 远端同理再走一层：`ssh -o StrictHostKeyChecking=no h "rm -rf /tmp/x"` 里 `-o` 是 ssh
        // 自己的连接选项，删除旗标在远端正文那个 `rm` 上。不分开读就会把 `-o` 报成「认不出的
        // 删除选项」，同时看不见真正递归的 `-rf`——两个方向都错。
        const remoteDeleter = segment.remoteDeleter;
        const deleter = remoteDeleter !== undefined && remoteDeleter !== null
            && (remoteDeleter.opClass === 'delete' || remoteDeleter.opClass === 'destroy')
            ? remoteDeleter
            : undefined;
        const deleteFlags = deleter === undefined ? (segment.flags ?? []) : deleter.flags;
        const deletesTree = isFind
            || deleter?.program === 'find'
            || (Array.isArray(segment.execInner) && segment.execInner.length > 0);
        // `find -delete` 删的是匹配到的整棵树：find 的命令面行只是读族放行行，
        // 这一格把它抬到与 `rm` 同档（交 AI），不留在「放行」。
        if ((segment.opClass === 'delete' || segment.opClass === 'destroy')
            && (isFind || deleter?.program === 'find') && deleteFlags.includes('-delete'))
            keep('tree-delete', 'write', scopes);
        if ((segment.opClass === 'delete' || segment.opClass === 'destroy') && deletesTree === false) {
            // `recursive-delete` 只记账、不定档：它没有对应的表行，档位该由 `rm` 那一行和
            // 目标落在哪一行（工作区／区外）说话。以前这里走 keep，理由不在 floor 就默认 ask，
            // 等于代码替表判了一次——`rm -rf build` 这种工作区内的递归删除因此被抬成问人。
            if (deleteFlags.some(flag => RECURSIVE_FLAG.test(flag) || flag === '--recursive')) {
                reasons.add('recursive-delete');
                recordWhere('recursive-delete', 'write', scopes);
            }
            // 认不出的旗标＝字母表里没有的字母。组合不参与判断：`-rf` 逐字母查得过，
            // 不因为"整词没登记"被当成未知；`-i` 以前漏在这里，现在认得（认得≠放行，
            // 它照样落在 rm 那一行的档位上）。
            if (deleteFlags.some(flag => !isKnownDeleteFlag(flag))
                && keep('unrecognized-delete-flag', 'write', scopes))
                reasons.add('unrecognized-delete-flag');
        }
    }
    // 远端按方向分档（A10 拆方向／ 拆目的地）：下载与无载荷查询交模型判（不弹人）；
    // 上行传内容出厂交模型，但目的地在公网／判不出时由目的地闸升人工；远端执行默认仍人工。
    if (downloadScopes.length > 0)
        keep('remote-download', 'write', downloadScopes);
    if (remoteReadScopes.length > 0)
        keep('remote-read', 'write', remoteReadScopes);
    // 上行／远端执行这两族不再在 grant 里定档：它们的档位由网络面那几行按目的地和方向格
    // 说话（无主机时由末位「判不出」行说话）。这里连记账也不做了——理由码一旦带着档位
    // 进 floor，就会替表作主，那就是被拔掉的第二套裁判。
    // 授权面覆盖这次发布时，外传行降成交模型（仍不直接放行）；排除句优先。
    // 判据④：用户点名目的地＝用户自己答应，公网也照这一条降——目的地闸不推翻点名授权。
    for (const { preset, index } of exfilHits) {
        const scopes = [segmentScopes[index]];
        // 用户点过发布目的地 ⇒ 别加档：表说 ai 就交模型，表说 ask 就问人（照表，不替表改）。
        if (publishAuthorized(facts.segments[index], authorization)) {
            keep(preset, 'write', scopes);
            continue;
        }
        riseByDestination(preset, [index]);
    }
    // 「一次删得太多」这条理由随表行一起撤了：删得多不多由目标自己算，
    // 要拦就在表里写行，不在这里给自己加一档。
    for (const [index, target] of facts.targets.entries()) {
        const scopes = scopesOfTarget(index);
        const dynamic = target.dynamic === true;
        const area = dynamic ? target.areaHit : target.rootHit;
        if (area !== 'outside' && area !== 'unknown')
            continue;
        const op = opOfTarget(target);
        // 只有文件操作才走「工作区外」：`eval "$X"` 的 `$X` 是命令正文，不是文件路径；
        // 它归命令面的 eval 行判，不能被这格当成区外写。
        const dynamicFile = (op === 'read' || op === 'write' || op === 'delete')
            && ['exec', 'privilege', 'destroy', 'other'].includes(String(target.opClass)) === false;
        if (dynamic && dynamicFile === false)
            continue;
        // 动态目标的区判不出（`$f` 运行时才展开）：不再由代码替表决定档位。
        // 以前这里把读和写写死成 ai、删写死成问人——表上 `write:'ask'` 而代码给 ai，
        // 翻表永远看不到真相。现在三个动作一律按表取：表说 ask 就问人，
        // 表说 ai 才交模型。要降这一格，请改表，代码不再有自己的意见。
        if (dynamic && area === 'unknown') {
            const action = actionOf('path-outside-trusted-roots', op);
            if (action !== 'off' && action !== '') {
                record('path-outside-trusted-roots', op, scopes);
                reasons.add('path-outside-trusted-roots');
            }
            continue;
        }
        // 角色未定（解释器参数判不出读还是写）：读、写两格都记进命中表，交给 policy.pick 的
        // unknown 支在两格之间取。只按 opOfTarget 记 write 一格时，pick 看不到 read='ai'，
        // 未定就只能退回「写＝必问人」——那正是同一个读参数被当成区外写的成因。
        // 读／写两格都记成标签，交给裁判层在两格之间取；reasons 现在是全量标签，
        // 它不再自己把整次调用拉成 ask，所以这里也照常记一份供台账看。
        if (String(target.opClass) === 'unknown') {
            for (const op of ['read', 'write']) {
                const action = actionOf('path-outside-trusted-roots', op);
                if (action === '' || action === 'off')
                    continue;
                record('path-outside-trusted-roots', op, scopes);
            }
            reasons.add('path-outside-trusted-roots');
            continue;
        }
        if (keep('path-outside-trusted-roots', op, scopes))
            reasons.add('path-outside-trusted-roots');
    }
    // 删的是目录／符号链接／设备、内容没有第二份副本——这两档不再由代码
    // 自己造理由。删的是什么、内容有没有第二份，仍是事实层给的事实，只是不再自动等于
    // 一条人工下界；要这条下界，就在表里写一行。

    // 降档三问已经搬到裁判层：它同时看得见命中行、命中格和授权范围，理由层不再改档。
    const scopeState = downgradable.size === 0 ? 'no-host' : authorizationScopeOf(facts, authorization);
    const disposability = disposabilityFacts(facts);
    const scoped = { hits, segmentScopes, targetScopes, downgraded: [], scope: scopeState };
    // 状态只由裁判层的表结论映射，ladder 会覆盖；这里留 auto 只是给直调的测试一个默认值。
    // reasons 现在是全量命中标签，不拉高、不降级、不参与判定。
    return { state: 'auto', reasons: [...reasons], disposability, ...scoped };
}

// 把「这一段是不是发布」「授权面覆不覆盖它」两问暴露给调用方——
// index.js 要在执行成功后按目标记账（一次性消费），不能自己复制一份匹配逻辑。
export { publishAuthorized, publishTargetOf };

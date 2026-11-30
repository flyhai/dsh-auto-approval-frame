// 「这次跑的是哪个脚本文件、命令表里该写哪一行」——两件事一起算，因为用的是同一段。
//
// 为什么不能从整条命令串切前缀：`cd x && VAR=1 ./build.bat test > log` 这串里既有 cd 也有
// 环境变量赋值，按字符串从开头切出来的「前缀」比不中命令表的任何一段（那张表是**逐段**比
// program＋words 的）。所以前缀只能由承载脚本的那一段给出。
//
// 也不从 `facts.targets` 找：那条路只给「解释器带脚本参数」（`python x.py`）产生
// `role=script-read`；`./build.bat test` 这种「脚本自己就是命令」的执行压根不产目标，
// 之前就是卡在这里——路径没登记，审计条目就没有 scriptProvenance，卡片上那颗按钮永远不出现。
import { statSync } from 'node:fs';
import { isScriptPath } from './provenance.js';
import { normalizePath } from './paths.js';

/** 目录真的在才认：候选路径是「本来以为是哪儿」，验过存在才算锚点。 */
function isDirectoryAt(path) {
    if (typeof path !== 'string' || path === '')
        return false;
    try {
        return statSync(path).isDirectory();
    }
    catch {
        return false;
    }
}

/**
 * 这一段的工作目录：确定的直接用；不确定时按候选的置信序取**第一个真实存在**的目录
 * （与 `facts.js` 同一套规则）；都不成立就返回空串——**不回退到工作区根**。
 * 回退到工作区根会算出一个看着像、实际错的路径（`cd x && ./build.bat | tail` 实测
 * 算成 `<ws>/build.bat`），指纹读不到、hash 为 null，按钮永远不出现；更坏的是工作区根
 * 恰好有同名文件时，会把错的文件绑进规则行。
 */
function cwdOfSegment(segment, roots) {
    const certain = String(segment?.cwd ?? '');
    if (certain !== '')
        return certain;
    const candidates = Array.isArray(segment?.cwdCandidates) ? segment.cwdCandidates : [];
    const hit = candidates.find(path => isDirectoryAt(path));
    if (hit !== undefined)
        return hit;
    return '';
}

/**
 * 这一段是不是在跑某个脚本文件？是就给出路径与规则行前缀，不是就给 undefined。
 * 只认 `execFamily === 'interpreter'` 且来源算得稳（dynamic !== true）的段：
 * `bash -c "…"`（正文在命令里）的族是 command，`python -`／heredoc（正文从 stdin 来）
 * 的脚本参数不是文件，两条都天然落空。
 */
export function scriptOfSegment(segment, roots = {}) {
    if (segment === null || segment === undefined || typeof segment !== 'object')
        return undefined;
    if (String(segment.execFamily ?? '') !== 'interpreter')
        return undefined;
    if (segment?.interpreterVerdict?.dynamic === true)
        return undefined;
    const program = String(segment.program ?? '').replace(/^\.\//, '');
    const first = String(segment.words?.[0] ?? '').replace(/^\.\//, '');
    const direct = isScriptPath(program);
    const viaArg = direct !== true && isScriptPath(first);
    if (direct !== true && viaArg !== true)
        return undefined;
    const match = direct === true ? program : `${program} ${first}`;
    // 「完整命令」那一档要写进规则行的原文：只取承载脚本的这一段（program＋words），
    // 不是整条命令行。整条串里有 `cd … &&`、`2>&1 | tail`，命令表按段逐词比，永远不中。
    const exact = [program, ...(Array.isArray(segment.words) ? segment.words : [])]
        .map(word => String(word ?? '')).filter(word => word !== '').join(' ');
    const raw = direct === true ? String(segment.program ?? '') : String(segment.words?.[0] ?? '');
    const base = cwdOfSegment(segment, roots);
    if (base === '')
        return { match, exact };
    let path;
    try {
        path = normalizePath(raw, base, roots.home);
    }
    catch {
        return { match, exact };
    }
    return path === '' || path === undefined ? { match, exact } : { path, match, exact };
}

/**
 * 这次调用要跑的是哪份脚本——**全插件只此一处**。
 *
 * 为什么必须收成一处：这个答案有三个消费者，而它们以前各算各的——卡片上那颗「放行这个脚本」
 * 按钮与台账（`index.js`）用上面 `scriptOfSegment` 算出来的路径，命令表里「命令+内容匹配」
 * 那一行（`ladder.js`）却仍从 `facts.targets` 找 `script-read` 目标。后者只覆盖
 * `python x.py` 那种写法，`./build.bat test` 这种「脚本自己就是命令」的执行拿不到路径，
 * 于是那一行的内容比对永远比不过、永远落到兜底交 AI——用户看到的就是「规则写了不生效」，
 * 而按钮和记录都好好的，两处说法互相打脸。
 *
 * 取法：段本身算得出来的优先（它同时给出规则行前缀与原文），事实层登记了 `script-read`
 * 目标时以那份路径为准（那条路验过存在性，更可靠）。
 */
export function scriptOfFacts(facts, roots = {}) {
    let viaSegment;
    for (const segment of facts?.segments ?? []) {
        viaSegment = scriptOfSegment(segment, roots);
        if (viaSegment !== undefined)
            break;
    }
    const target = (facts?.targets ?? []).find(item => item?.role === 'script-read'
        && item.path && item.dynamic !== true);
    if (target !== undefined)
        return { ...(viaSegment ?? {}), path: target.path };
    return viaSegment;
}

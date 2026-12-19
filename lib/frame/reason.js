/** 审批卡上那句理由的中英两份。
 *  宿主契约是 LocalizedText（`{ en, [locale] }`，`packages/core/tools/src/contracts.ts`），
 *  客户端按当前界面语言取（`ctx.locale.resolveText`）。以前只给一句中文串：界面切英文时
 *  卡上那行仍是中文。
 *  规则正文（用户自己写的台账规则行、路径、评审摘要）是数据，两种语言里带同一份原文，不翻译。 */
export function cardReason(en, zh) {
    return { en, zh };
}

const SPEAKER_EN = {
    内置规则: 'built-in rule',
    外项目闸: 'foreign-project gate',
    事实闸: 'fact gate',
    自定义规则: 'custom rule',
};

/** `speakerOf` 的主语英文对照；表外的新主语原样带（数据，不猜译名）。 */
export function speakerEn(said) {
    const text = String(said ?? '');
    return SPEAKER_EN[text] ?? text;
}

const CONFIRM = 'your confirmation required';

/** `askText` 卡头结论句的英文对照，分支顺序与 `index.js` 的 askText 一一对应。
 *  只覆盖卡头那一句结论：动作摘要、内容指纹、语法提示是中文数据，随详情区走，不在此翻译。 */
export function askHeadEn({ verdict, unableTier, readProofWhy, by, rule, factText, syntax, releaseBlock } = {}) {
    const label = String(rule ?? '').trim();
    if (verdict !== undefined && verdict !== null) {
        const why = verdict.unableReason === undefined ? '' : String(verdict.unableReason);
        const detail = String(verdict.summary ?? '').trim();
        if (verdict.unableReason === 'context_too_large' || verdict.unableReason === 'evidence_incomplete')
            return detail === '' ? `Not sent to AI review: evidence incomplete — ${CONFIRM}` : detail;
        if (unableTier === 'framework') {
            const proofWhy = String(readProofWhy ?? '').trim();
            return proofWhy === ''
                ? `The framework cannot prove this step is read-only, and the AI gave no conclusion — ${CONFIRM}`
                : `The framework cannot prove this step is read-only: ${proofWhy}, and the AI gave no conclusion — ${CONFIRM}`;
        }
        if (unableTier === 'reviewer')
            return `AI review looked at it and cannot decide: ${detail === '' ? (why === '' ? 'no reason given' : why) : detail} — ${CONFIRM}`;
        if (verdict.status === 'reviewed' && verdict.decision === 'allow' && releaseBlock !== undefined) {
            const blocked = `${releaseBlock.text}${releaseBlock.detail === undefined || releaseBlock.detail === '' ? '' : `: ${releaseBlock.detail}`}`;
            return `AI review said allow, the framework did not release: ${blocked} — ${CONFIRM}`;
        }
        if (verdict.status === 'reviewed' && verdict.decision === 'block') {
            const code = String(verdict.reasonCode ?? '').trim();
            const invalid = code === '' || code === 'other';
            return invalid
                ? `Review rejected it without a mechanical reason (${code === '' ? 'empty' : code}), ${CONFIRM}`
                : `Review recommends rejection, but the current tier cannot block it directly — ${CONFIRM}`;
        }
        return `AI cannot decide, ${CONFIRM}${why === '' ? '' : ` — reason: ${why}`}`;
    }
    if (by === 'floor')
        return `Built-in rule needs your confirmation`;
    if (label.startsWith('别的项目根且未点名'))
        return `This path in another project root is not named by you — ${CONFIRM}`;
    if (by === 'fact') {
        const hint = String(syntax ?? '').trim();
        if (hint !== '')
            return `Framework fact: ${hint}`;
        const said = String(factText ?? '').trim()
            .replace(/^事实(?:闸|下界)\s*[：:]\s*/, '')
            .replace(/\s*[＝=]\s*问人\s*$/, '')
            .trim();
        return said === '' ? `The framework is not sure — ${CONFIRM}` : `${said} — ${CONFIRM}`;
    }
    return `Custom rule needs your confirmation`;
}

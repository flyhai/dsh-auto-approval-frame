// L4 audit store: day-segmented, hash-chained JSONL with a manifest that
// carries a per-segment sha256 and counts, retention pruning with tombstones,
// and a verifier that checks chain, sequence and manifest in one pass.
//
// Layout (all under `dir`):
// state.json                 running pointer: sequence/lastHash/current segment
// manifest.jsonl             segment-closed / retention-pruned / audit-cleared
// verify-cache.json          per-segment memo of "these exact bytes verified so"
// YYYY-MM-DD[.N].jsonl       the entries themselves
// legacy/                    imported pre-0.5 ledger files, kept as evidence
import { createHash, randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { appendFileSync, closeSync, existsSync, linkSync, mkdirSync, openSync, readFileSync, readSync, readdirSync, renameSync, rmSync, statSync, truncateSync, unlinkSync, writeFileSync, writeSync } from 'node:fs';
import { basename, join } from 'node:path';
import { threadId } from 'node:worker_threads';
import { numericDefault } from './config-defaults.js';

const GENESIS = '0'.repeat(64);
const SEGMENT_PATTERN = /^(\d{4}-\d{2}-\d{2})(?:\.(\d+))?\.jsonl$/;
const MANIFEST = 'manifest.jsonl';
const STATE = 'state.json';
const VERIFY_CACHE = 'verify-cache.json';
const VERIFY_CACHE_VERSION = 1;
const SCHEMA_VERSION = 1;
// A14：进程间互斥用的锁文件与耐心上限。等待总时长＝60×50ms＝3s：第一版给 1.2s，
// 在套跑与磁盘忙时会耗尽 ⇒ 一次**正常的**追加被判 lock-busy 丢掉（wiring 里表现为
// 台账少一行、断言红；单独复跑又绿＝典型偶发）。等待够久，才配说「真的抢不到」。
const LOCK_FILE = '.append.lock';
const LOCK_TRIES = 60;
const LOCK_SLEEP_MS = 50;
const LOCK_STALE_MS = 10_000;
// 建锁与写 pid 之间的真实停顿（判据 3）：空锁文件在这段窗口里**不算 stale**，
// 窗口过了才按「创建者可能崩在写之前」处理。取 15s：必须明显大于一次 append 的等待预算
// （60×50ms＋抖动≈5s），否则「等到一半窗自然过期」会被误当成可接管。
// 实测副产物（**不在本版改**，另记）：窗 15s ＞ 重试预算满额 12.58s ⇒ 若真崩在
// 写 pid 之前，紧随其后的那一次追加会等满次数后 `audit-lock-busy` 被拒、**丢掉这一条**。
// 缩短窗会与既有判据 3 断言（窗内 ok=0）直接冲突，属"改断言凑绿"，故只报不改。
const LOCK_WRITE_GRACE_MS = 15_000;

export const DECISION_TEXT = {
    allowed: '已放行', ask: '转人工确认', blocked: '已拦截', delegated: '未接管',
    approved: '已批准', rejected: '已拒绝', cancelled: '没答（取消／关窗）', unavailable: '没有应答通道',
    failed: '失败', info: '信息',
};
export const CATEGORY_TEXT = {
    tool: '工具调用', command: '命令安全', file: '文件安全', network: '网络安全',
    sensitive: '敏感信息表', approval: '人工审批', config: '配置变更',
    lifecycle: '生命周期', audit: '审计维护',
};
export const LAYER_TEXT = {
    floor: '内置规则', rules: '自定义', fact: '框架校验', host: '客户端返回',
    fast: 'AI 快判', deep: 'AI 深评',
    human: '人工', redact: '结果脱敏', lifecycle: '生命周期', config: '配置变更',
    audit: '审计维护', none: '未判定',
};

export function chainHash(prevHash, bodyText) {
    return createHash('sha256').update(`${prevHash}|${bodyText}`).digest('hex');
}

export function bodyTextOf(entry) {
    const { prevHash, hash, ...rest } = entry;
    return JSON.stringify(rest);
}

const sha256 = buffer => createHash('sha256').update(buffer).digest('hex');

function dayStamp(ts) {
    const date = new Date(ts);
    return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;
}

function parseLines(text) {
    const entries = [];
    for (const line of text.split('\n')) {
        if (line.trim() === '')
            continue;
        try {
            entries.push(JSON.parse(line));
        }
        catch {
            // A corrupt line is reported by verify; query just skips it.
        }
    }
    return entries;
}

/** One-line human rendering, used by the Markdown export. */
export function renderEntry(entry) {
    const time = new Date(entry.timestamp ?? 0).toLocaleString('zh-CN', { hour12: false });
    const parts = [
        DECISION_TEXT[entry.decision] ?? entry.decision ?? '-',
        CATEGORY_TEXT[entry.category] ?? entry.category ?? '-',
    ];
    if (entry.toolName)
        parts.push(`工具 ${entry.toolName}`);
    if (entry.commandPreview)
        parts.push(`动作 ${entry.commandPreview}`);
    // 规则路线的文案自 13:0x 起自带「命中规则…｜规则结果…」整句，不再重复挂「规则」前缀。
    if (entry.rule)
        parts.push(String(entry.rule).startsWith('命中规则') ? String(entry.rule) : `规则 ${entry.rule}`);
    if (entry.layer)
        parts.push(`层级 ${LAYER_TEXT[entry.layer] ?? entry.layer}`);
    if (entry.message)
        parts.push(`备注 ${entry.message}`);
    return `[${time}] ${parts.join(' · ')}`;
}

export function createAuditStore({ dir, now = () => Date.now(),
    maxSegmentBytes = numericDefault('maxSegmentBytes'),
    retentionDays = numericDefault('retentionDays'),
    maxTotalBytes = numericDefault('maxTotalBytes') }) {
    const statePath = join(dir, STATE);
    const manifestPath = join(dir, MANIFEST);
    const verifyCachePath = join(dir, VERIFY_CACHE);
    let state = { sequence: 0, lastHash: GENESIS, currentSegment: undefined, closedSegments: [] };
    let loaded = false;

    // ── 派生查询索引（只读主账的影子，落盘 audit/index.sqlite）────────────────
    // 列全部来自一行台账里已有的字段；正文/命令/消息一律不进库，查询时按指针回主账精读。
    // 索引是可选加速：首次启动扫一次主账重建并落盘，之后启动只补尾部新增行（旧段不重读），
    // 任何异常都吞掉并回到现读现算，绝不因为索引失败挡住写账。
    // 每次操作开库、用完即关：不留常驻句柄（Windows 上持久句柄会让台账目录删不掉），
    // 开一次持久库是毫秒级，远比重放全部 jsonl（实测 14 万行 ≈1.9s）便宜。
    let indexDb = null;
    let indexStmt = null;
    let indexBroken = false;
    let statsCache = null; // indexStats 结果缓存；索引变动时置 null，命中时省掉全量 GROUP BY。
    let totalCache = null; // 全账卡数缓存；COUNT(DISTINCT) 在 11 万行上建 B-tree 需近 1s，只在索引变动时重算。
    // 本实例是否已确认库里有完整基线（复用了落盘索引或刚重建完）。
    // 没有基线时 append 不许写库：否则会把 builtSeq 推到最新却只含新增那几行，
    // 下次启动校验水位相等会误判健康、会话审计查空。
    let indexBuilt = false;
    let indexDepth = 0;
    const INDEX_FILE = 'index.sqlite';
    const INDEX_SCHEMA = 2;
    const indexPath = join(dir, INDEX_FILE);
    const INDEX_DDL = `
        CREATE TABLE IF NOT EXISTS entries (
            seq       INTEGER,
            dedupe    TEXT,
            session   TEXT,
            origin    TEXT,
            origin_name TEXT,
            event     TEXT,
            decision  TEXT,
            layer     TEXT,
            category  TEXT,
            ts        INTEGER,
            segment   TEXT,
            line_from INTEGER,
            line_len  INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_session_ts ON entries(session, ts);
        CREATE INDEX IF NOT EXISTS idx_session_seq ON entries(session, seq);
        CREATE INDEX IF NOT EXISTS idx_origin ON entries(origin);
        CREATE INDEX IF NOT EXISTS idx_origin_seq ON entries(origin, seq);
        CREATE INDEX IF NOT EXISTS idx_dedupe ON entries(dedupe);
        CREATE INDEX IF NOT EXISTS idx_seq ON entries(seq);
        CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
    `;
    function indexOpen() {
        if (indexBroken || indexDb !== null)
            return indexDb;
        // 打不开（损坏／不是 sqlite）就删档重开一次；再失败才放弃索引路。
        for (let attempt = 0; attempt < 2; attempt += 1) {
            try {
                mkdirSync(dir, { recursive: true });
                const db = new DatabaseSync(indexPath);
                try {
                    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = OFF; PRAGMA busy_timeout = 3000;');
                    db.exec(INDEX_DDL);
                }
                catch (error) {
                    try { db.close(); } catch {}
                    throw error;
                }
                indexDb = db;
                indexStmt = db.prepare(`INSERT INTO entries
                    (seq, dedupe, session, origin, origin_name, event, decision, layer, category, ts, segment, line_from, line_len)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
                return indexDb;
            }
            catch {
                indexDb = null;
                indexStmt = null;
                if (attempt === 0) {
                    for (const suffix of ['', '-wal', '-shm']) {
                        try { rmSync(indexPath + suffix, { force: true }); } catch {}
                    }
                }
            }
        }
        indexBroken = true;
        return null;
    }
    function indexClose() {
        const db = indexDb;
        indexDb = null;
        indexStmt = null;
        if (db !== null) {
            try { db.close(); } catch {}
        }
    }
    // 顶层索引入口（query／counts／append／prune／clear）都经它：一次操作只开一次库，
    // 最外层退出即关句柄；嵌套调用只计数不重复开关。
    function withIndex(fn) {
        if (indexOpen() === null)
            return fn();
        indexDepth += 1;
        try {
            return fn();
        }
        finally {
            indexDepth -= 1;
            if (indexDepth === 0)
                indexClose();
        }
    }
    // 已入索引的段名与字节数：{ name: size }。启动校验拿它对旧段，旧段大小没变就不读。
    function segmentSizes() {
        const sizes = {};
        for (const name of segmentFiles()) {
            try { sizes[name] = statSync(join(dir, name)).size; }
            catch { /* 读不到大小的段不进指纹，下次校验失配重建 */ }
        }
        return sizes;
    }
    // 把水位／链尾／段大小／计数缓存写进 meta（一次事务）。append、rebuild、补尾后都调它。
    function indexStamp() {
        if (indexDb === null)
            return;
        try {
            const run = indexDb.exec.bind(indexDb);
            run('BEGIN');
            try {
                const set = indexDb.prepare('INSERT INTO meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v');
                set.run('schema', String(INDEX_SCHEMA));
                set.run('builtSeq', String(state.sequence));
                set.run('lastHash', String(state.lastHash));
                set.run('segments', JSON.stringify(segmentSizes()));
                if (totalCache !== null) set.run('total', String(totalCache));
                if (statsCache !== null) set.run('stats', JSON.stringify({ total: statsCache.total, sessions: [...statsCache.sessions] }));
                run('COMMIT');
            }
            catch {
                try { run('ROLLBACK'); } catch {}
            }
        }
        catch { /* 元数据写失败只让下次启动补尾或重建，不挡查询 */ }
    }
    // 从 meta 读回计数缓存：复用落盘索引或补尾时，计数不用再全账 GROUP BY 一遍。
    function restoreCaches() {
        try {
            const total = indexMeta('total');
            const stats = indexMeta('stats');
            if (total !== undefined && Number.isFinite(Number(total)))
                totalCache = Number(total);
            if (stats !== undefined) {
                const parsed = JSON.parse(stats);
                if (Number.isFinite(parsed?.total) && Array.isArray(parsed?.sessions))
                    statsCache = { total: parsed.total, sessions: new Map(parsed.sessions) };
            }
        }
        catch { /* 缓存读不出就留给首次查询现算 */ }
    }
    function indexMeta(key, value) {
        if (indexDb === null)
            return undefined;
        try {
            if (value === undefined) {
                const row = indexDb.prepare('SELECT v FROM meta WHERE k = ?').get(key);
                return row?.v;
            }
            indexDb.prepare('INSERT INTO meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v').run(key, String(value));
        }
        catch {
            return undefined;
        }
    }
    // 把一行台账的筛选字段与指针写进索引。entry 是完整解析对象，text 是落盘原文，
    // from/len 是这行在段文件里的字节位置——回读时按它精确定位，不读整段。
    function indexAdd(entry, segment, lineFrom, lineLen) {
        if (indexOpen() === null || indexStmt === null)
            return;
        const dedupe = entry.toolCallId ?? entry.actionHash ?? null;
        // 计数缓存增量维护前，先判这一行是不是"新卡"：有键按 dedupe 去重，
        // 无键行按 §+seq 各自成卡（必新）。必须在 INSERT 前判，否则刚写的行会骗过查询。
        let isNewCard = true;
        if (dedupe !== null) {
            try {
                isNewCard = indexDb.prepare('SELECT 1 FROM entries WHERE dedupe = ? LIMIT 1').get(dedupe) === undefined;
            }
            catch { isNewCard = true; }
        }
        try {
            indexStmt.run(
                Number.isFinite(entry.sequence) ? entry.sequence : 0,
                dedupe,
                String(entry.sessionId ?? ''),
                String(entry.originSessionId ?? ''),
                String(entry.originSessionName ?? ''),
                typeof entry.eventType === 'string' ? entry.eventType : '',
                typeof entry.decision === 'string' ? entry.decision : '',
                typeof entry.layer === 'string' ? entry.layer : '',
                typeof entry.category === 'string' ? entry.category : '',
                Number.isFinite(entry.timestamp) ? entry.timestamp : null,
                segment, lineFrom, lineLen,
            );
        }
        catch {
            // 索引写失败不影响主账；下次查询会因水位对不上而重建。
        }
        // 缓存热着（说明已算过）就跟着加，避免下次查询又全账 COUNT(DISTINCT)。
        if (totalCache !== null && isNewCard) {
            totalCache += 1;
            if (statsCache !== null) {
                const sid = String(entry.sessionId ?? '');
                if (sid !== '')
                    statsCache.sessions.set(sid, (statsCache.sessions.get(sid) ?? 0) + 1);
                statsCache.total = totalCache;
            }
        }
    }
    // 把一段原文从 startFrom 字节起逐行灌进索引；行原文不进库，只记字节位置。
    // counter 给了就顺手算折卡计数（重建用）；chain 给了就校验新行链接得上（补尾用）。
    // 返回 { ok, last }：ok=false 表示截短或链接不上，调用方回退全量重建。
    function indexFeed(name, startFrom, put, counter, chain) {
        let buffer;
        try { buffer = readFileSync(join(dir, name)); }
        catch { return { ok: true, last: null }; }
        if (startFrom > buffer.length)
            return { ok: false, last: null };
        let from = startFrom;
        let last = null;
        while (from < buffer.length) {
            let end = buffer.indexOf(0x0a, from);
            if (end === -1) end = buffer.length;
            const raw = buffer.subarray(from, end).toString('utf8');
            const len = end - from;
            if (raw.trim() !== '') {
                try {
                    const entry = JSON.parse(raw);
                    if (chain !== null && chain !== undefined) {
                        if (entry.prevHash !== chain.prev)
                            return { ok: false, last };
                        chain.prev = entry.hash;
                    }
                    const seq = Number.isFinite(entry.sequence) ? entry.sequence : 0;
                    const dedupe = entry.toolCallId ?? entry.actionHash ?? null;
                    if (counter !== null && counter !== undefined) {
                        // 与 INDEX_GROUP 逐字同口径：有键按键去重，无键每行各一张（§+seq）。
                        const gk = dedupe !== null ? String(dedupe) : `\u00a7${seq}`;
                        if (!counter.seen.has(gk)) {
                            counter.seen.add(gk);
                            const sid = String(entry.sessionId ?? '');
                            if (sid !== '')
                                counter.perSession.set(sid, (counter.perSession.get(sid) ?? 0) + 1);
                        }
                    }
                    put(entry, seq, dedupe, name, from, len);
                    last = { sequence: seq, hash: typeof entry.hash === 'string' ? entry.hash : undefined };
                }
                catch { /* 坏行由 verify 报，重建／补尾时跳过 */ }
            }
            from = end + 1;
        }
        return { ok: true, last };
    }
    // 逐段扫描主账原文重建索引：字节偏移在扫的时候现算，行原文不进库，只记位置。
    function indexRebuild() {
        if (indexOpen() === null)
            return false;
        try {
            // 一次事务灌完整本账：逐行自动提交会让冷启动重建慢好几倍。
            const load = indexDb.prepare(`INSERT INTO entries
                (seq, dedupe, session, origin, origin_name, event, decision, layer, category, ts, segment, line_from, line_len)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
            const put = (entry, seq, dedupe, segment, from, len) => load.run(
                seq, dedupe,
                String(entry.sessionId ?? ''),
                String(entry.originSessionId ?? ''),
                String(entry.originSessionName ?? ''),
                typeof entry.eventType === 'string' ? entry.eventType : '',
                typeof entry.decision === 'string' ? entry.decision : '',
                typeof entry.layer === 'string' ? entry.layer : '',
                typeof entry.category === 'string' ? entry.category : '',
                Number.isFinite(entry.timestamp) ? entry.timestamp : null,
                segment, from, len,
            );
            // exec 是 native 方法，解绑后调用会 Illegal invocation，必须绑回 indexDb。
            const run = indexDb.exec.bind(indexDb);
            run('BEGIN');
            try {
                run('DELETE FROM entries');
                run('DELETE FROM meta');
                // 灌库的同时把计数也算好：COUNT(DISTINCT) 在 11 万行上要近 1s，
                // 既然这趟已经逐行读原文了，顺手用 Set/Map 算出同一口径的卡数。
                const counter = { seen: new Set(), perSession: new Map() };
                for (const name of segmentFiles())
                    indexFeed(name, 0, put, counter, null);
                run('COMMIT');
                indexBuilt = true;
                totalCache = counter.seen.size;
                statsCache = { total: counter.seen.size, sessions: counter.perSession };
                indexStamp();
                return true;
            }
            catch (error) {
                try { run('ROLLBACK'); } catch {}
                throw error;
            }
        }
        catch {
            return false;
        }
    }
    // 冷启动补尾：落盘索引已覆盖到 builtSeq，旧段一行不重读，只把 builtSeq 之后的新行补进库。
    // 返回 true＝库已对齐；false＝对不上（索引缺失／旧段被改／链接不上），调用方回退全量重建。
    function indexCatchUp() {
        if (indexMeta('schema') !== String(INDEX_SCHEMA))
            return false;
        const builtText = indexMeta('builtSeq');
        const builtSeq = Number(builtText);
        const stampText = indexMeta('segments');
        if (builtText === undefined || !Number.isFinite(builtSeq) || stampText === undefined)
            return false;
        let stamp;
        try { stamp = JSON.parse(stampText); }
        catch { return false; }
        if (stamp === null || typeof stamp !== 'object' || Array.isArray(stamp))
            return false;
        const names = segmentFiles();
        const stamped = Object.keys(stamp).sort((left, right) => segmentOrder(left).localeCompare(segmentOrder(right)));
        // 已入索引的段必须原样还在：被裁掉／被换掉就说明库不能复用。
        for (const name of stamped) {
            if (!names.includes(name))
                return false;
        }
        if (stamped.length === 0) {
            if (state.sequence !== 0)
                return false;
            indexStamp();
            return true;
        }
        const lastStamped = stamped[stamped.length - 1];
        // 旧段（最后一个已入索引段之前）大小必须与入索引时逐字相等——旧内容不会变。
        for (const name of stamped.slice(0, -1)) {
            try {
                if (statSync(join(dir, name)).size !== stamp[name])
                    return false;
            }
            catch { return false; }
        }
        let lastSize;
        try { lastSize = statSync(join(dir, lastStamped)).size; }
        catch { return false; }
        if (!Number.isFinite(stamp[lastStamped]) || lastSize < stamp[lastStamped])
            return false; // 段被截短：不是追加，重建
        const orderOf = name => segmentOrder(name);
        const newer = names
            .filter(name => orderOf(name).localeCompare(orderOf(lastStamped)) > 0)
            .sort((left, right) => orderOf(left).localeCompare(orderOf(right)));
        const hasTail = lastSize > stamp[lastStamped] || newer.length > 0;
        // 没有新字节：库就是最新的；把计数缓存读回来并刷新段指纹（幂等）。
        if (!hasTail) {
            if (builtSeq !== state.sequence || indexMeta('lastHash') !== state.lastHash)
                return false;
            restoreCaches();
            indexStamp();
            return true;
        }
        const expectedPrev = indexMeta('lastHash');
        restoreCaches();
        const run = indexDb.exec.bind(indexDb);
        run('BEGIN');
        try {
            const put = (entry, seq, dedupe, segment, from, len) => indexAdd(entry, segment, from, len);
            const chain = { prev: expectedPrev };
            let last = null;
            const feed = (name, startFrom) => {
                const result = indexFeed(name, startFrom, put, null, chain);
                if (result.ok !== true)
                    return false;
                if (result.last !== null)
                    last = result.last;
                return true;
            };
            if (!feed(lastStamped, stamp[lastStamped]))
                throw new Error('catch-up-chain');
            for (const name of newer) {
                if (!feed(name, 0))
                    throw new Error('catch-up-chain');
            }
            // 补完必须正好落在账本当前尾上：序号和链尾都对得上才算对齐。
            if (last === null || last.sequence !== state.sequence || last.hash !== state.lastHash)
                throw new Error('catch-up-tail');
            run('COMMIT');
            indexBuilt = true;
            if (statsCache === null) indexStats();
            if (totalCache === null) totalCache = statsCache?.total ?? indexTotal();
            indexStamp();
            return true;
        }
        catch {
            try { run('ROLLBACK'); } catch {}
            statsCache = null;
            totalCache = null;
            return false;
        }
    }
    // 每次查询前校验：首次打开先尝试复用落盘索引并补尾；对不上才全量重建。
    // 同进程内已建好基线后，只剩两次 meta 读，接近零成本。
    function indexReady() {
        if (!loaded)
            load();
        if (indexOpen() === null)
            return false;
        if (!indexBuilt) {
            if (indexCatchUp()) {
                indexBuilt = true;
                return true;
            }
            return indexRebuild();
        }
        if (indexMeta('builtSeq') !== String(state.sequence) || indexMeta('lastHash') !== String(state.lastHash))
            return indexCatchUp() ? true : indexRebuild();
        return true;
    }
    // 按指针批量回主账精读：同一段只开一次句柄，逐行定点读，不整段解析。
    // 一行一次 open/close 在万行会话里是灾难（实测 8s），按段分组后降到百毫秒。
    function readIndexedBatch(rows) {
        const bySegment = new Map();
        for (const row of rows) {
            if (!bySegment.has(row.segment)) bySegment.set(row.segment, []);
            bySegment.get(row.segment).push(row);
        }
        const out = [];
        for (const [segment, list] of bySegment) {
            let fd;
            try { fd = openSync(join(dir, segment), 'r'); }
            catch { continue; }
            try {
                for (const row of list) {
                    try {
                        const buf = Buffer.allocUnsafe(row.line_len);
                        let read = 0;
                        while (read < row.line_len) {
                            const n = readSync(fd, buf, read, row.line_len - read, row.line_from + read);
                            if (n <= 0) break;
                            read += n;
                        }
                        if (read === row.line_len) out.push({ seq: row.seq, entry: JSON.parse(buf.toString('utf8')) });
                    }
                    catch { /* 坏行跳过，与 parseLines 一致 */ }
                }
            }
            finally { closeSync(fd); }
        }
        // 按段分组读会打乱跨段的 seq 序；恢复成 SQL 的 seq 升序，分组口径才与全量路一致。
        out.sort((a, b) => a.seq - b.seq);
        return out.map(item => item.entry);
    }
    // 折卡键与 approvalKeyOf 同口径：有调用号按调用号折，没有的每行各成一组。
    const INDEX_GROUP = "COALESCE(dedupe, char(167) || seq)";
    // 结构化筛选谓词——与 prepareFilters 的 rowPass 逐条对齐；关键词不在这里判，
    // 因为正文不落库，关键词那层在回主账读原文后交给现有 filterEntries 判。
    // sessionVariant：会话筛选可选 session / origin 单列，或默认 both（OR）。
    // 会话标签走两条单列查询再合并，让 idx_session_ts 与 idx_origin_seq 各自生效；
    // OR 会逼 sqlite 扫全索引，热查询也要百毫秒级（实测 132ms）。
    function indexWhere(filters, sessionVariant = 'both') {
        const clauses = [];
        const args = [];
        const sessionId = typeof filters.sessionId === 'string' ? filters.sessionId.trim() : '';
        // 子会话按自己 ID 查：根会话 sessionId 与执行者 originSessionId 任一相等即命中。
        if (sessionId !== '') {
            if (sessionVariant === 'session') { clauses.push('session = ?'); args.push(sessionId); }
            else if (sessionVariant === 'origin') { clauses.push('origin = ?'); args.push(sessionId); }
            else { clauses.push('(session = ? OR origin = ?)'); args.push(sessionId, sessionId); }
        }
        const hidden = Array.isArray(filters.hide)
            ? filters.hide
            : (typeof filters.hide === 'string' ? filters.hide.split(',').map(item => item.trim()).filter(Boolean) : []);
        if (hidden.length > 0) {
            clauses.push(`event NOT IN (${hidden.map(() => '?').join(',')})`);
            args.push(...hidden);
        }
        // timestamp 缺失的行在 rowPass 里不会被 from/to 排除，SQL 里也要放过 NULL。
        if (Number.isFinite(filters.from)) { clauses.push('(ts IS NULL OR ts >= ?)'); args.push(filters.from); }
        if (Number.isFinite(filters.to)) { clauses.push('(ts IS NULL OR ts <= ?)'); args.push(filters.to); }
        if (typeof filters.decision === 'string' && filters.decision !== '') { clauses.push('decision = ?'); args.push(filters.decision); }
        if (typeof filters.layer === 'string' && filters.layer !== '') {
            if (filters.layer === 'rule') clauses.push("layer IN ('floor','rules')");
            else { clauses.push('layer = ?'); args.push(filters.layer); }
        }
        if (typeof filters.category === 'string' && filters.category !== '') { clauses.push('category = ?'); args.push(filters.category); }
        return { sql: clauses.length > 0 ? ` WHERE ${clauses.join(' AND ')}` : '', args };
    }
    // 带会话 ID 时拆成两条单列查询；其余筛选照旧。两路结果在调用处按 gk／seq 合并去重。
    function indexFilterVariants(filters) {
        const sessionId = typeof filters.sessionId === 'string' ? filters.sessionId.trim() : '';
        return sessionId === '' ? [indexWhere(filters)]
            : [indexWhere(filters, 'session'), indexWhere(filters, 'origin')];
    }
    // 结构化筛选后的候选行指针，按 seq 升序——留给关键词场景回主账读原文再判。
    function indexCandidateRows(filters) {
        try {
            const bySeq = new Map();
            for (const { sql, args } of indexFilterVariants(filters)) {
                const rows = indexDb.prepare(`SELECT seq, segment, line_from, line_len FROM entries${sql} ORDER BY seq ASC`).all(...args);
                for (const row of rows)
                    if (!bySeq.has(row.seq)) bySeq.set(row.seq, row);
            }
            return [...bySeq.values()].sort((left, right) => left.seq - right.seq);
        }
        catch { return null; }
    }
    // 分页：SQL 直接按折卡键分组、以组内首次出现的 seq 倒序取 offset..limit 组，
    // 再取这些组的全部行指针，回主账精读。组间/组内顺序随后由 groupApprovals 复现。
    function indexPagedRows(filters, offset, limit) {
        const variants = indexFilterVariants(filters);
        try {
            // 每条索引路各取自己口径的 top(offset+limit)，合并后再全局排序取一页。
            // 某组落在自己那路的 top N 之外，不可能进全局 top N，故不会漏。
            const picked = new Map();
            for (const { sql, args } of variants) {
                const rows = indexDb.prepare(
                    `SELECT ${INDEX_GROUP} AS gk, MIN(seq) AS first_seq FROM entries${sql} GROUP BY gk ORDER BY first_seq DESC LIMIT ? OFFSET ?`
                ).all(...args, limit, offset);
                for (const row of rows)
                    if (!picked.has(row.gk)) picked.set(row.gk, row);
            }
            const page = [...picked.values()].sort((left, right) => right.first_seq - left.first_seq).slice(0, limit);
            if (page.length === 0) return [];
            const keys = page.map(row => row.gk);
            const more = keys.map(() => '?').join(',');
            const bySeq = new Map();
            for (const { sql, args } of variants) {
                const andOrWhere = sql !== '' ? `${sql} AND ` : ' WHERE ';
                const rows = indexDb.prepare(
                    `SELECT seq, segment, line_from, line_len FROM entries${andOrWhere}${INDEX_GROUP} IN (${more}) ORDER BY seq ASC`
                ).all(...args, ...keys);
                for (const row of rows)
                    if (!bySeq.has(row.seq)) bySeq.set(row.seq, row);
            }
            return readIndexedBatch([...bySeq.values()].sort((left, right) => left.seq - right.seq));
        }
        catch { return null; }
    }
    function indexCount(filters) {
        try {
            const groups = new Set();
            for (const { sql, args } of indexFilterVariants(filters)) {
                const row = indexDb.prepare(`SELECT ${INDEX_GROUP} AS gk FROM entries${sql}`).all(...args);
                for (const item of row)
                    if (item.gk !== null) groups.add(item.gk);
            }
            return groups.size;
        }
        catch { return null; }
    }
    // 会话审计的「主会话」下拉要列全这个根会话派出去的子代理，不能只看刚读到的那一页。
    // origin 已经在索引里，这里一次 GROUP BY 就够；名字取同一子会话下记过的非空值。
    function indexOrigins(sessionId) {
        if (indexDb === null || sessionId === '')
            return [];
        try {
            return indexDb.prepare(`SELECT origin AS id, MAX(origin_name) AS name FROM entries
                WHERE session = ? AND origin != '' GROUP BY origin ORDER BY origin`).all(sessionId);
        }
        catch { return []; }
    }
    // 只数全账组数（去重折卡键），不算 per-session group by——会话审计只有会话计数
    // 有时用不到那张 sessions 表，为它做一次全量 GROUP BY 是白花几百毫秒。
    function indexTotal() {
        if (totalCache !== null)
            return totalCache;
        try {
            const n = Number(indexDb.prepare(`SELECT COUNT(DISTINCT ${INDEX_GROUP}) AS n FROM entries`).get()?.n ?? 0);
            totalCache = n;
            return n;
        }
        catch { return null; }
    }
    // 全账组数与按会话组数——与 recount 同口径：有键按 key 去重，无键每行各一条。
    // 只在确实需要 sessions 表（如全局 view 要按会话报数）时才调；结果缓存到索引变动。
    function indexStats() {
        if (statsCache !== null)
            return statsCache;
        try {
            const total = Number(indexDb.prepare(`SELECT COUNT(DISTINCT ${INDEX_GROUP}) AS n FROM entries`).get()?.n ?? 0);
            const sessions = new Map();
            for (const row of indexDb.prepare(
                `SELECT session, COUNT(DISTINCT ${INDEX_GROUP}) AS n FROM entries WHERE session != '' GROUP BY session`
            ).all())
                sessions.set(row.session, Number(row.n));
            statsCache = { total, sessions };
            return statsCache;
        }
        catch { return null; }
    }
    // A14 判据 6：落盘失败要有个**能问的地方**——上层据此决定"需批准的动作转人工"，
    // 而不是对着静默失败继续走"自动放行"。读侧拿它说"这条账现在写不下去"。
    // 只把**终态**（目录不可写）钉成 false：锁忙、段尾未确认是下一次可以重试的状态，
    // 一次瞬时失败不许把整个进程永久锁死——旧形一次 lock-busy 就 writable=false，
    // 之后每个入口都不再尝试写，直到重启。
    let failure;
    const isWritable = () => failure === undefined || failure.retryable === true;

    // `2026-10-27.10.jsonl` must sort after `2026-10-27.9.jsonl`; a plain
    // string sort would put `.1` before the base segment and break the chain.
    const segmentOrder = name => {
        const match = SEGMENT_PATTERN.exec(name);
        return match === null ? name : `${match[1]}#${String(Number(match[2] ?? 0)).padStart(6, '0')}`;
    };
    const segmentFiles = () => {
        try {
            return readdirSync(dir).filter(name => SEGMENT_PATTERN.test(name))
                .sort((left, right) => segmentOrder(left).localeCompare(segmentOrder(right)));
        }
        catch {
            return [];
        }
    };

    function saveState() {
        try {
            const temporary = `${statePath}.tmp`;
            writeFileSync(temporary, JSON.stringify(state, null, 2));
            renameSync(temporary, statePath);
        }
        catch {
            // The store stays usable; verify will report a missing segment if
            // the pointer and the files diverge.
        }
    }

    function appendManifest(record) {
        try {
            mkdirSync(dir, { recursive: true });
            appendFileSync(manifestPath, `${JSON.stringify({ ...record, timestamp: record.timestamp ?? now() })}\n`);
        }
        catch {
            // Manifest writes are best effort; the segments remain authoritative.
        }
    }

    function load() {
        loaded = true;
        try {
            const parsed = JSON.parse(readFileSync(statePath, 'utf8'));
            if (Number.isFinite(parsed?.sequence) && typeof parsed?.lastHash === 'string') {
                state = {
                    sequence: parsed.sequence,
                    lastHash: parsed.lastHash,
                    currentSegment: typeof parsed.currentSegment === 'string' ? parsed.currentSegment : undefined,
                    closedSegments: Array.isArray(parsed.closedSegments) ? parsed.closedSegments.filter(name => typeof name === 'string') : [],
                };
                if (state.currentSegment !== undefined) {
                    const currentPath = join(dir, state.currentSegment);
                    // 只为对一次尾指针 ⇒ 走段尾几 KB，不把整段读进内存（50MB 段＝开机白等一趟）。
                    const tail = existsSync(currentPath) ? tailRecord(currentPath, statSync(currentPath).size) : undefined;
                    if (tail !== undefined && tail.sequence === state.sequence && tail.hash === state.lastHash)
                        return;
                }
                else if (state.currentSegment === undefined)
                    return;
            }
        }
        catch {
            // fall through to segment recovery
        }
        const files = segmentFiles();
        if (files.length === 0) {
            state = { sequence: 0, lastHash: GENESIS, currentSegment: undefined, closedSegments: [] };
            return;
        }
        const current = files[files.length - 1];
        // 恢复分支照旧整段读＋宽口径解析：末行被截断时要**跳过坏行取最后一条好行**，
        // 而段尾读（`tailRecord`）的判据是「凑不出完整末行就算看不清」——那是追加侧要的严，
        // 不是开机恢复要的宽。这条是冷路径（state.json 缺失或与段尾不符才走），不值当为它换语义。
        const entries = parseLines(readFileSync(join(dir, current), 'utf8'));
        const last = entries[entries.length - 1];
        state = {
            sequence: Number.isFinite(last?.sequence) ? last.sequence : 0,
            lastHash: typeof last?.hash === 'string' ? last.hash : GENESIS,
            currentSegment: current,
            closedSegments: files.slice(0, -1),
        };
    }

    /** * 判据 1(b) 修因：`load` 发生在**拿锁之前**，两进程同时起步时都读到
     * 「目录里没有段、序号 0」；先拿锁的建出 `day.jsonl`，后拿锁的内存里
     * `currentSegment` 仍是 undefined ⇒ `nextSegmentPath` 见 `day.jsonl` 已存在就取
     * `day.1.jsonl`；新段的尾是 absent ⇒ 拿着本进程的 0 去铸号 ⇒ 双段、两段各从 1 起、
     * 链从这里分叉（实测 3/3 轮：两个段各 1..5，verify 报 sequence-gap／prev-hash-mismatch）。
     * 拿锁之后再读一遍 state.json（只读指针，不扫段），后手才会落到同一个段、接着真尾号。
     */
    function reloadPointer() {
        try {
            const parsed = JSON.parse(readFileSync(statePath, 'utf8'));
            if (Number.isFinite(parsed?.sequence) === false || typeof parsed?.lastHash !== 'string')
                return;
            if (parsed.sequence <= state.sequence)
                return;
            state = {
                sequence: parsed.sequence,
                lastHash: parsed.lastHash,
                currentSegment: typeof parsed.currentSegment === 'string' ? parsed.currentSegment : undefined,
                closedSegments: Array.isArray(parsed.closedSegments)
                    ? parsed.closedSegments.filter(name => typeof name === 'string')
                    : state.closedSegments,
            };
        }
        catch {
            // 没有 state.json／读不清：保持本进程指针，readTail 的 fresh 分支还会兜一次。
        }
    }

    function nextSegmentPath(day) {
        let index = 0;
        let name = `${day}.jsonl`;
        while (existsSync(join(dir, name))) {
            index += 1;
            name = `${day}.${index}.jsonl`;
        }
        return join(dir, name);
    }

    function closeSegment() {
        const name = state.currentSegment;
        if (name === undefined)
            return;
        const path = join(dir, name);
        state.currentSegment = undefined;
        if (!existsSync(path)) {
            saveState();
            return;
        }
        // 一次读盘喂两件事：行数／首尾行要有条目数（口径＝可解析的行数，坏行不算，
        // 与 `verify` 的 `manifest-count` 同一把尺），段指纹也用同一份字节算——
        // 旧写法在这里读第二遍整段（一次 `readFileSync` 数行、再一次 `readFileSync` 算指纹），
        // 50MB 段就多一趟全量 IO。
        const buffer = readFileSync(path);
        const entries = parseLines(buffer.toString('utf8'));
        if (entries.length === 0) {
            rmSync(path, { force: true });
            saveState();
            return;
        }
        const first = entries[0];
        const last = entries[entries.length - 1];
        appendManifest({
            event: 'segment-closed',
            segment: name,
            entryCount: entries.length,
            firstSequence: first.sequence ?? null,
            lastSequence: last.sequence ?? null,
            firstHash: first.hash ?? null,
            lastHash: last.hash ?? null,
            fileSha256: sha256(buffer),
        });
        if (!state.closedSegments.includes(name))
            state.closedSegments.push(name);
        saveState();
        prune();
    }

    function pickSegment(ts) {
        mkdirSync(dir, { recursive: true });
        const day = dayStamp(ts);
        if (state.currentSegment !== undefined) {
            const currentPath = join(dir, state.currentSegment);
            const sameDay = state.currentSegment === `${day}.jsonl` || state.currentSegment.startsWith(`${day}.`);
            const size = existsSync(currentPath) ? statSync(currentPath).size : 0;
            if (sameDay && size < maxSegmentBytes)
                return currentPath;
            closeSegment();
        }
        const path = nextSegmentPath(day);
        state.currentSegment = basename(path);
        return path;
    }

    /** Drop whole closed segments past the age or size budget; each drop leaves a tombstone. */
    function prune() {
        try {
            const files = segmentFiles().filter(name => name !== state.currentSegment);
            if (files.length === 0)
                return;
            const nowMs = now();
            const cutoff = nowMs - Math.max(1, retentionDays) * 24 * 60 * 60 * 1000;
            const rows = files.map(name => {
                const path = join(dir, name);
                return { name, path, size: statSync(path).size, dateMs: new Date(`${name.slice(0, 10)}T00:00:00`).getTime() };
            });
            let total = rows.reduce((sum, row) => sum + row.size, 0);
            const removed = new Set();
            for (const row of rows) {
                if (Number.isFinite(row.dateMs) && row.dateMs < cutoff) {
                    removed.add(row.name);
                    total -= row.size;
                }
            }
            for (const row of rows.slice().sort((left, right) => segmentOrder(left.name).localeCompare(segmentOrder(right.name)))) {
                if (total <= maxTotalBytes)
                    break;
                if (removed.has(row.name))
                    continue;
                removed.add(row.name);
                total -= row.size;
            }
            for (const name of removed) {
                const path = join(dir, name);
                const entries = parseLines(readFileSync(path, 'utf8'));
                const last = entries[entries.length - 1];
                appendManifest({
                    event: 'retention-pruned',
                    segment: name,
                    entryCount: entries.length,
                    lastSequence: last?.sequence ?? null,
                    lastHash: last?.hash ?? null,
                    reason: 'retention',
                });
                rmSync(path, { force: true });
                state.closedSegments = state.closedSegments.filter(item => item !== name);
            }
            if (removed.size > 0) {
                saveState();
                // 派生索引跟着删被裁段的行，否则计数仍把已裁段算进去，与主账对不上。
                if (indexBuilt) {
                    withIndex(() => {
                        try {
                            const drop = indexDb.prepare('DELETE FROM entries WHERE segment = ?');
                            for (const name of removed)
                                drop.run(name);
                            statsCache = null;
                            totalCache = null;
                            indexStamp();
                        }
                        catch {
                            statsCache = null;
                            totalCache = null;
                        }
                    });
                }
            }
        }
        catch {
            // Retention must never break an append.
        }
    }

    /** * 多实例共用同一个目录时的尾指针重读（F14）：本进程的 `state` 只在启动时读一次，
     * 第二个 profile／进程往同一条链追加后，第一个进程仍拿着旧的 sequence／lastHash——
     * 两边都会从旧尾铸号 ⇒ 重复序号、链分叉。每次追加前只读**尾部几 KB**（不整档重读，
     * 那会把 50 MB 段读成热点），尾比我们的指针新就adopt。
     *
     * A14：返回值改成**四态**——旧实现只有「有/没有」，读不到就照本进程指针写，
     * 于是「段尾看不清」和「段尾本来就不存在」被压成同一种结果 ⇒ 尾不可确认时也敢铸号。
     * 现在区分：`absent`(真的没有，可用指针)／`stale`(尾不比指针新，用指针)／`fresh`(adopt)
     * ／`unconfirmed`(有内容但末行读不清 ⇒ **不许铸号**)。
     */
    /** * 段尾最后一条**完整**行——`readTail`（追加前的尾比对）与 `load`
     * （开机对指针／恢复指针）共用这一把尺。
     * 旧形只读末 8KB 再 `shift()` 掉首行：记录一长（命令原样整条进账，>8KB 很常见）
     * 或窗口恰好切在行首，都会把唯一那行当成"半行"丢掉 ⇒ 看一眼就永远 `unconfirmed`，
     * 重启也修不好。现在按 64KB 起倍增回读，直到找到上一条换行为止；末字节不是换行
     * 才是真的半行。返回 `undefined`＝凑不出可解析的末行 ⇒ 由调用方决定怎么处理。
     */
    function tailRecord(path, size) {
        try {
            const handle = openSync(path, 'r');
            try {
                for (let window = Math.min(size, 64 * 1024); ; window = Math.min(size, window * 4)) {
                    const from = Math.max(0, size - window);
                    const buffer = Buffer.alloc(size - from);
                    let read = 0;
                    // 单次 readSync 允许短读：没读满就继续要，别把尾巴 0 字节当内容。
                    while (read < buffer.length) {
                        const got = readSync(handle, buffer, read, buffer.length - read, from + read);
                        if (got <= 0)
                            break;
                        read += got;
                    }
                    if (read !== buffer.length)
                        return undefined;
                    const text = buffer.toString('utf8');
                    if (text.length === 0)
                        return undefined;
                    // 文件最后一个字节不是换行＝末行没写完（半行）——这才是真看不清。
                    if (text[text.length - 1] !== '\n')
                        return undefined;
                    const body = text.slice(0, -1);
                    const cut = body.lastIndexOf('\n');
                    if (cut >= 0)
                        return parseTailLine(body.slice(cut + 1));
                    if (from === 0)
                        return parseTailLine(body);
                }
            }
            finally {
                closeSync(handle);
            }
        }
        catch {
            return undefined;
        }
    }

    function parseTailLine(line) {
        try {
            const parsed = JSON.parse(line);
            return Number.isFinite(parsed?.sequence) && typeof parsed?.hash === 'string' ? parsed : undefined;
        }
        catch {
            return undefined;
        }
    }

    /** * 尾看不清时的自愈（只在持锁临界区里调）：
     *   ① 整条记录写完了、只差收尾换行 ⇒ 补一个 `\n`；
     *   ② 半截记录且指针仍停在上一整行 ⇒ 截掉这段（它从未记账）；
     *   ③ 尾段是一整片 `0x00`（NTFS 先扩长度、数据没落盘）⇒ 截到上一个换行，并把指针退回
     *      最后一条真账——`0x00` 不可能是合法 JSON 内容，无须与指针比对，也不存在误截。
     * 指针与能读到的整行对不上时**不动**（看不清就保持 fail-closed）。
     * @returns 修复动作名；`undefined`＝没把握，别碰。
     */
    function repairTail(path) {
        try {
            const buffer = readFileSync(path);
            if (buffer.length === 0)
                return undefined;
            if (buffer[buffer.length - 1] === 0x0a)
                return undefined;                  // 有收尾换行却仍看不清 ⇒ 不是截断，别乱动
            const text = buffer.toString('utf8');
            const cut = text.lastIndexOf('\n');
            // `cut` 是**字符**下标，`truncateSync` 收的是字节数：中文台账里两者差得很远
            // （一句中文 3 字节），照字符下标截会把真账截掉半条。全 ASCII 的时候才碰巧相等。
            const cutBytes = cut < 0 ? 0 : Buffer.byteLength(text.slice(0, cut + 1), 'utf8');
            const fragment = cut >= 0 ? text.slice(cut + 1) : text;
            const before = cut >= 0 ? text.slice(0, cut) : '';
            const prevCut = before.lastIndexOf('\n');
            const lastComplete = cut >= 0 ? parseTailLine(before.slice(prevCut + 1)) : undefined;
            let fragmentRecord;
            try {
                fragmentRecord = JSON.parse(fragment);
            }
            catch {
                fragmentRecord = undefined;
            }
            const same = record => record !== undefined
                && record.sequence === state.sequence
                && record.hash === state.lastHash;
            // ③ 零尾：进程被强杀/重启时 NTFS 会把文件长度先扩出去、数据却没落盘，读出来是一整片
            // `0x00`。它既不是半行、也不是缺换行，上面两支都认不出 ⇒ 一条崩溃就能把台账永久卡死
            // 尾部一整片 0x00 时 state 的序号已推到末条之后，此后每次 append 都是
            // tail-unconfirmed，所有工具调用被迫转人工。
            // 只认「换行之后整段全 0」这一种形状：`0x00` 进不了合法 JSON，截掉不会误伤真账；
            // 段头全是 0（`cut < 0`）不在此列——那时没有可退的整行，仍按看不清处理。
            if (cut >= 0 && fragment !== '' && /^\0+$/.test(fragment) && lastComplete !== undefined) {
                const keptBytes = cutBytes;
                const pointerBefore = { sequence: state.sequence, lastHash: state.lastHash };
                truncateSync(path, keptBytes);
                // 指针必须跟着回到文件里的最后一条：state 领先时若照旧用 19237 铸号，新记录的
                // prevHash 会指向一条从未落盘的 hash，链从这一条起就断了。以文件为准。
                state.sequence = lastComplete.sequence;
                state.lastHash = lastComplete.hash;
                saveState();
                appendManifest({ event: 'audit.tail-repaired', segment: basename(path),
                    repair: 'zero-tail-truncated', droppedBytes: buffer.length - keptBytes,
                    pointerBefore, pointerAfter: { sequence: state.sequence, lastHash: state.lastHash } });
                return 'zero-tail-truncated';
            }
            if (same(fragmentRecord)) {
                appendFileSync(path, '\n');
                appendManifest({ event: 'audit.tail-repaired', segment: basename(path),
                    repair: 'newline-added', fragmentBytes: Buffer.byteLength(fragment) });
                return 'newline-added';
            }
            if (same(lastComplete)) {
                truncateSync(path, cutBytes);
                appendManifest({ event: 'audit.tail-repaired', segment: basename(path),
                    repair: 'partial-truncated', droppedBytes: Buffer.byteLength(fragment) });
                return 'partial-truncated';
            }
            // 整个段只有这段半行、指针还在原点 ⇒ 它从未记账，清成空段。
            if (cut < 0 && state.sequence === 0 && state.lastHash === GENESIS) {
                truncateSync(path, 0);
                appendManifest({ event: 'audit.tail-repaired', segment: basename(path),
                    repair: 'partial-truncated', droppedBytes: buffer.length });
                return 'partial-truncated';
            }
            return undefined;
        }
        catch {
            return undefined;
        }
    }

    function readTail(path) {
        let size;
        try {
            size = statSync(path).size;
        }
        catch {
            // 查不到 size＝文件不存在（新段）；有文件却查不到 size＝拦不住的情况 ⇒ 不许铸号。
            return existsSync(path) ? { kind: 'unconfirmed' } : { kind: 'absent' };
        }
        if (size === 0)
            // 空段却带着非零指针＝有人清过这段，指针与文件已经分家 ⇒ 不可确认。
            return state.sequence > 0 ? { kind: 'unconfirmed' } : { kind: 'absent' };
        const parsed = tailRecord(path, size);
        if (parsed === undefined)
            return { kind: 'unconfirmed' };   // 有字节却凑不出一行＝读到半行，属于看不清
        return parsed.sequence > state.sequence
            ? { kind: 'fresh', sequence: parsed.sequence, hash: parsed.hash }
            : { kind: 'stale', sequence: parsed.sequence, hash: parsed.hash };
    }

    /** * A14 判据 5：追加必须互斥。旧实现「读尾 → 铸号 → append」三步之间没有锁——
     * 两个进程同时读到同一个尾 ⇒ 铸出同一个号码、链从这里分叉，`verify` 事后才发现。
     * 这里用 `<dir>/.append.lock`（`wx` 即排他创建）把三步关进一段临界区；
     * 锁文件本身带 pid 与时间戳，持有者已死或超时即视为 stale 并接管（避免一次崩溃永久卡死）。
     * @returns `{ok:true}` 拿到锁；`{ok:false,reason}` 拿不到（此时调用方必须拒绝写，不得退化成"照旧写"）。
     *   `audit-lock-busy` 是瞬时的（另一个进程正持有）；`audit-dir-unwritable` 才是终态。
     */
    function acquireLock() {
        const lockPath = join(dir, LOCK_FILE);
        try {
            mkdirSync(dir, { recursive: true });
        }
        catch {
            return { ok: false, reason: 'audit-dir-unwritable' };
        }
        for (let attempt = 0; attempt < LOCK_TRIES; attempt += 1) {
            try {
                // 判据 3：**内容先落齐再原子露面**。旧形 `openSync(wx)` 之后才写 pid，
                // 两者之间锁文件是空的——另一进程读到空锁会当 stale 删掉，竞态窗就长在这条缝里。
                // 现在写临时文件再 `linkSync`（目标已存在即 EEXIST，原子、没有空壳中间态）。
                const meta = `${JSON.stringify({ pid: process.pid, tid: threadId, at: Number(now()) })}\n`;
                if (createLockAtomically(lockPath, meta) === true)
                    return { ok: true };
                const staleReason = staleLockReason(lockPath);
                if (staleReason !== undefined) {
                    const stale = lockMetaOf(lockPath);
                    try {
                        rmSync(lockPath, { force: true });
                        noteLockReclaim(stale, staleReason);
                        sleepSync(jitter(LOCK_SLEEP_MS / 4));   // 抢完抖一下再试，避免两边同时抢同一把失效锁
                        continue;
                    }
                    catch {
                        sleepSync(jitter(LOCK_SLEEP_MS));
                    }
                }
                else
                    sleepSync(jitter(LOCK_SLEEP_MS));
            }
            catch (error) {
                // 建不了锁＝目录不可写：直说，不偷偷退化成无锁追加。
                if (error?.code !== 'EEXIST')
                    return { ok: false, reason: 'audit-dir-unwritable' };
                sleepSync(jitter(LOCK_SLEEP_MS));
            }
        }
        return { ok: false, reason: 'audit-lock-busy' };
    }

    function releaseLock() {
        const lockPath = join(dir, LOCK_FILE);
        for (let attempt = 0; attempt < 3; attempt += 1) {
            try {
                rmSync(lockPath, { force: true });
                return;
            }
            catch {
                // 删不掉不抛：下一次 acquire 会按「同 pid 残留」当场回收。
                sleepSync(jitter(LOCK_SLEEP_MS / 4));
            }
        }
    }

    /** * 原子建锁：先把内容写进临时文件，再 `linkSync` 到锁名（已存在即 EEXIST）。
     * 文件系统不支持硬链接（FAT／部分网络盘）时退回 `writeFileSync(flag:'wx')`——
     * 那条路仍有极小的空壳窗口，由 staleLockReason 的空锁宽限窗兜住。
     */
    function createLockAtomically(lockPath, meta) {
        const tmp = `${lockPath}.${process.pid}.${Math.floor(Math.random() * 1e9)}.tmp`;
        try {
            writeFileSync(tmp, meta);
            try {
                linkSync(tmp, lockPath);
                return true;
            }
            catch (error) {
                if (error?.code === 'EEXIST')
                    return false;
                if (['EPERM', 'ENOSYS', 'EOPNOTSUPP', 'EXDEV'].includes(String(error?.code ?? '')))
                    writeFileSync(lockPath, meta, { flag: 'wx' });
                else
                    throw error;
                return true;
            }
        }
        catch (error) {
            if (error?.code === 'EEXIST')
                return false;
            throw error;
        }
        finally {
            try {
                unlinkSync(tmp);
            }
            catch {
                // 临时文件已被消费（或环境不允许删）：不影响主流程。
            }
        }
    }

    /** 判活（判据 2）：能发 0 号信号＝活着；EPERM＝活着但无权发信号；其余（ESRCH…）＝死。 */
    function isPidAlive(pid) {
        if (Number.isInteger(pid) === false || pid <= 0)
            return false;
        if (pid === process.pid)
            return true;
        try {
            process.kill(pid, 0);
            return true;
        }
        catch (error) {
            // 只有 `ESRCH`（找不到该进程）才算死。旧写法把「非 EPERM 的一切」都当死，
            // 于是 EACCES／EINVAL／宿主代理抛的怪码都会被读成"持有者不在了"⇒ 抢活锁 ⇒
            // 并发双写。实测 audit-lock 判据 2 偶发 ok=2（活锁被抢），就是这个兜底太宽。
            // 判不准时一律当活着：宁可等一把真失效的锁，也不能抢活锁。
            return String(error?.code ?? '') !== 'ESRCH';
        }
    }

    /** * 锁是否失效（判据 2）：临界区是同步的、只有毫秒级，所以「acquire 时锁还在」
     * 只可能是残留——不是"另一个进程正在写"。
     *   - 同 pid＋同 tid：本线程同步写，不可能同时握两把 ⇒ 上一次释放失败留下的残留，当场回收。
     *     旧写法 同 pid 恒判活 ⇒ 一次删锁失败就把这个进程的台账永久卡死。
     *     （worker 线程共用 pid，所以还要比 tid；跨线程的锁走下面的超龄判据。）
     *   - 超龄（> LOCK_STALE_MS）：临界区不可能写这么久；持有者 pid 即使还活着，
     *     Windows 复用 pid 也会让它看起来活着 ⇒ 同样按残留回收。pid 死活只用于留痕原因。
     *   - 空／半截锁：给 LOCK_WRITE_GRACE_MS 宽限窗，过了按「崩在写之前」处理。
     * @returns 失效原因；`undefined`＝锁有效（或刚消失，直接重试创建即可）。
     */
    function staleLockReason(lockPath) {
        let text;
        let info;
        try {
            text = readFileSync(lockPath, 'utf8');
            info = statSync(lockPath);
        }
        catch (error) {
            // 只有"锁文件确实不存在"才可抢。旧写法把读不到／查不到（EBUSY、EPERM、
            // 杀软占用、宿主代理抛错）也当成"可以抢"——文件明明在，却被判成没有，
            // 于是活锁被接管。实测 audit-lock 判据 3（空锁宽限窗）偶发 ok=1 就是这个口子。
            if (String(error?.code ?? '') !== 'ENOENT')
                return undefined;
            // 代理层偶发把存在的文件报成 ENOENT：无论真假都别抢——真不存在时
            // 下一轮 createLockAtomically 会直接建成。
            return undefined;
        }
        let meta = null;
        try {
            meta = JSON.parse(text);
        }
        catch {
            meta = null;
        }
        const at = Number(meta?.at);
        if (Number.isFinite(at) === false) {
            // 空壳窗口：建锁与写 pid 之间，**不许**被读成 stale。
            return Number(now()) - Number(info.mtimeMs) > LOCK_WRITE_GRACE_MS
                ? 'empty-lock-grace-expired'
                : undefined;
        }
        const pid = Number(meta?.pid);
        // 同 pid 还不够：worker 线程共用 pid。必须连 tid 也相同，才是「本线程同步写不可能重入」的残留。
        if (pid === process.pid && Number(meta?.tid) === threadId)
            return 'same-pid-orphan';
        return Number(now()) - at > LOCK_STALE_MS
            ? (isPidAlive(pid) === true ? 'over-age-live-pid' : 'over-age-dead-pid')
            : undefined;
    }

    /** 判据 2：接管失效锁要留痕。删之前先把持有者信息读出来——删掉就查不到了。 */
    function lockMetaOf(lockPath) {
        try {
            const info = statSync(lockPath);
            let meta = null;
            try {
                meta = JSON.parse(readFileSync(lockPath, 'utf8'));
            }
            catch {
                meta = null;
            }
            const pid = Number(meta?.pid);
            const at = Number(meta?.at);
            return {
                pid: Number.isFinite(pid) ? pid : null,
                tid: Number.isFinite(Number(meta?.tid)) ? Number(meta.tid) : null,
                at: Number.isFinite(at) ? at : null,
                mtimeMs: Math.round(info.mtimeMs),
            };
        }
        catch {
            return { pid: null, at: null, mtimeMs: null };
        }
    }

    function noteLockReclaim(meta, reason) {
        appendManifest({
            category: 'lifecycle',
            eventType: 'audit.lock-reclaimed',
            decision: 'info',
            layer: 'audit',
            reason,
            holderPid: meta.pid,
            holderTid: meta.tid,
            holderAt: meta.at,
            lockMtimeMs: meta.mtimeMs,
            reclaimer: process.pid,
        });
    }

    function jitter(base) {
        return base + Math.floor(Math.random() * base);
    }

    function sleepSync(ms) {
        try {
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.max(1, ms));
        }
        catch {
            // 没有 Atomics.wait 的环境：退化为不做等待，靠重试次数兜住。
        }
    }

    function append(record) {
        try {
            if (!loaded)
                load();
            const acquired = acquireLock();
            if (acquired.ok !== true) {
                // 拿不到锁就**不写**：宁可丢一条账，也不许写一条可能对不上链的号。
                // 锁忙／段尾未确认是下一轮可以再试的；只有目录不可写才把 writable 钉死。
                const retryable = acquired.reason === 'audit-lock-busy';
                failure = { reason: acquired.reason, retryable, at: now() };
                appendManifest({ category: 'lifecycle', eventType: 'audit.append-refused',
                    decision: 'info', layer: 'audit', reason: acquired.reason });
                return { ok: false, reason: acquired.reason, retryable, terminal: !retryable };
            }
            try {
                // 临界区里先对齐指针——拿锁前读到的 state 可能已被前一个持锁者推走。
                reloadPointer();
                const timestamp = Number.isFinite(record?.timestamp) ? record.timestamp : now();
                const path = pickSegment(timestamp);
                let tail = readTail(path);
                if (tail.kind === 'unconfirmed') {
                    // 先试一次自愈：半截尾／只差换行的整条记录都能在这里清掉。
                    // 修完还看不清才拒写——不许让一次崩溃永久卡死台账。
                    if (repairTail(path) !== undefined)
                        tail = readTail(path);
                }
                if (tail.kind === 'unconfirmed') {
                    // A14 判据 5 的后半：尾确认不了 ⇒ 拒绝铸号；但下一轮可以再试，
                    // 不许把整个进程永久标成不可写。
                    failure = { reason: 'tail-unconfirmed', retryable: true, at: now() };
                    appendManifest({ category: 'lifecycle', eventType: 'audit.append-refused',
                        decision: 'info', layer: 'audit', reason: 'tail-unconfirmed', segment: basename(path) });
                    return { ok: false, reason: 'tail-unconfirmed', retryable: true, terminal: false };
                }
                if (tail.kind === 'fresh') {
                    state.sequence = tail.sequence;
                    state.lastHash = tail.hash;
                }
                const body = { ...record, timestamp };
                delete body.id;
                delete body.schemaVersion;
                delete body.sequence;
                delete body.prevHash;
                delete body.hash;
                // A14 判据 7：四类出口（判决／交接／人工答复／最终结果）写同一条链，靠 callId 配对。
                // callId 空就写显式 null——"不知道是哪次调用"不能被写成"没有调用"。
                const callId = typeof body.callId === 'string' && body.callId !== '' ? body.callId : null;
                const line = { id: randomUUID(), schemaVersion: SCHEMA_VERSION, sequence: state.sequence + 1, ...body, callId };
                const text = JSON.stringify(line);
                const hash = chainHash(state.lastHash, text);
                const stored = `${JSON.stringify({ ...line, prevHash: state.lastHash, hash })}\n`;
                // 落盘前的段尾位置＝这一行的起点；新段文件尚未创建时从 0 起。
                const lineFrom = existsSync(path) ? statSync(path).size : 0;
                appendFileSync(path, stored);
                state = { ...state, sequence: line.sequence, lastHash: hash, currentSegment: basename(path) };
                saveState();
                // 索引是派生腿：主账已经落盘才写它，写失败只让索引落后、下次启动补尾。
                // 没有基线时不写库（否则会把水位推新却只有新增几行）；首次查询会补尾或重建。
                const wasBuilt = indexBuilt;
                if (wasBuilt) {
                    withIndex(() => {
                        indexAdd(line, basename(path), lineFrom, Buffer.byteLength(stored, 'utf8') - 1);
                        indexStamp();
                    });
                }
                if (!wasBuilt) { statsCache = null; totalCache = null; }
                // 新写入把旧 recount 缓存标脏（回退路用）；索引路靠上面的增量维护。
                countsDirty = true;
                failure = undefined;
                return { ok: true, sequence: line.sequence, hash, callId };
            }
            finally {
                releaseLock();
            }
        }
        catch (error) {
            failure = { reason: String(error?.message ?? error), retryable: false, at: now() };
            return { ok: false, reason: String(error?.message ?? error), retryable: false, terminal: true };
        }
    }

    /** A14 判据 7：按 callId 把一次调用的四类出口捞出来，判"这一条链是否齐"由调用方做。 */
    function entriesByCallId(callId) {
        if (typeof callId !== 'string' || callId === '')
            return [];
        const out = [];
        for (const name of segmentFiles()) {
            const rows = parseLines(readFileSync(join(dir, name), 'utf8'));
            for (const row of rows) {
                // parseLines 直接返回已解析的条目数组（没有 {entry} 这一层包装）。
                // 四类出口在台账里统一写 `toolCallId`（index.js:956 判决／1060 交接／
                // 1216 人工答复／1284 最终结果），`callId` 只是内部与测试用的别名
                // ⇒ 两者都要认，否则真机数据上一条也配不上（判据 7 就成空话）。
                const id = row?.callId ?? row?.toolCallId;
                if (id !== undefined && id !== null && String(id) === callId)
                    out.push(row);
            }
        }
        return out;
    }

    // 段名就是日期 ⇒ 带 `from`／`to` 的筛选可以整段跳过，不在区间里的字节不必进内存。
    // 判据保守：算不出这一段的日期（非标准段名）就当它在区间内，照旧读。
    function segmentOutsideRange(name, filters) {
        const match = SEGMENT_PATTERN.exec(name);
        if (match === null)
            return false;
        const date = new Date(Number(match[1].slice(0, 4)), Number(match[1].slice(5, 7)) - 1, Number(match[1].slice(8, 10)));
        const dayStart = date.getTime();
        const dayEnd = new Date(date.getFullYear(), date.getMonth(), date.getDate() + 1).getTime();
        if (Number.isFinite(filters.to) && filters.to < dayStart)
            return true;
        if (Number.isFinite(filters.from) && filters.from >= dayEnd)
            return true;
        return false;
    }

    function readAll(filters = {}) {
        const files = segmentFiles().filter(name => segmentOutsideRange(name, filters) === false);
        const entries = [];
        for (const name of files) {
            try {
                entries.push(...parseLines(readFileSync(join(dir, name), 'utf8')));
            }
            catch {
                // verify reports the unreadable segment.
            }
        }
        return entries;
    }

    // 筛选谓词的唯一所有者：`query` 的融合遍历与 `filterEntries`、`exportText` 都走它，
    // 免得「页面看到的」与「计数算的」长两副面孔。
    function prepareFilters(filters = {}, entries = []) {
        const rawKeyword = typeof filters.q === 'string' ? filters.q.trim().toLowerCase() : '';
        // 卡头编号写成 `id: chatcmpl-…`；整段粘进搜索框时把前缀剥掉，搜的仍是编号本身。
        const idPrefix = /^id:\s*(.+)$/.exec(rawKeyword);
        const keyword = idPrefix === null ? rawKeyword : idPrefix[1].trim();
        // 会话标签只认自己那一本账：判据是逐字相等，不是「包含」——会话 id 是整串，
        // 前缀相同是另一场会话。没有会话的记录（启动／配置变更）不属于任何会话，一律不进来。
        const sessionId = typeof filters.sessionId === 'string' ? filters.sessionId.trim() : '';
        const hidden = Array.isArray(filters.hide)
            ? filters.hide
            : (typeof filters.hide === 'string' ? filters.hide.split(',').map(item => item.trim()).filter(Boolean) : []);
        const haystackOf = entry => [entry.toolName, entry.toolCallId, entry.commandPreview, entry.message, entry.rule,
            Array.isArray(entry.reasons) ? entry.reasons.join(' ') : '', entry.disposability,
            Array.isArray(entry.targetAreas) ? entry.targetAreas.map(item => `${item?.input ?? ''} ${item?.area ?? ''} ${item?.why ?? ''}`).join(' ') : '',
            entry.eventType]
            .filter(Boolean).join(' ').toLowerCase();
        const keyOf = entry => entry.toolCallId ?? entry.actionHash;
        // 关键词先过一遍可见行：同一通调用里只要有一行命中，整张卡的行都算命中。
        // 结果行不带命令原文，按行搜会把它从卡里剔掉——卡上少了结果，「命令结果」按钮也跟着消失。
        const rowPass = entry => {
            // 子会话按自己 ID 查：根会话 sessionId 与执行者 originSessionId 任一相等即命中。
            if (sessionId !== '' && String(entry.sessionId ?? '') !== sessionId
                && String(entry.originSessionId ?? '') !== sessionId)
                return false;
            if (hidden.includes(entry.eventType))
                return false;
            if (Number.isFinite(filters.from) && entry.timestamp < filters.from)
                return false;
            if (Number.isFinite(filters.to) && entry.timestamp > filters.to)
                return false;
            if (typeof filters.decision === 'string' && filters.decision !== '' && entry.decision !== filters.decision)
                return false;
            // 层级是「谁判的」：AI 快判／AI 深评／内置规则／自定义……。一次调用里各行层级不同，
            // 所以它只能单独筛，不能折进 decision 里。`rule` 是规则阶段的合称，
            // 把内置规则与自定义行一起带回；界面上的「规则来源」不参与这一格。
            if (typeof filters.layer === 'string' && filters.layer !== '') {
                const wanted = filters.layer === 'rule' ? ['floor', 'rules'] : [filters.layer];
                if (!wanted.includes(entry.layer))
                    return false;
            }
            if (typeof filters.category === 'string' && filters.category !== '' && entry.category !== filters.category)
                return false;
            return true;
        };
        const groupHits = new Set();
        if (keyword !== '') {
            for (const entry of entries) {
                if (rowPass(entry) === false)
                    continue;
                const key = keyOf(entry);
                if (key === undefined || key === null || groupHits.has(key))
                    continue;
                if (haystackOf(entry).includes(keyword))
                    groupHits.add(key);
            }
        }
        return entry => {
            if (rowPass(entry) === false)
                return false;
            if (keyword === '')
                return true;
            const key = keyOf(entry);
            // 没有调用键的簿记行各自成卡，只按自己那行匹配。
            if (key === undefined || key === null)
                return haystackOf(entry).includes(keyword);
            return groupHits.has(key);
        };
    }

    function filterEntries(entries, filters = {}) {
        const passes = prepareFilters(filters, entries);
        return entries.filter(entry => passes(entry));
    }

    /** * 一次调用在账本里是多行（命中→判定→答复→结果）。页面按调用折成一张卡，
     * 计数也必须同一口径，否则卡片数与「共 N 条」对不上（一条审批算一个）。
     * 折键与页面 groupEntries 逐字相同：`toolCallId` 优先，其次 `actionHash`；
     * 两个都没有的簿记行（启动／清空）各自算一条。
     */
    const approvalKeyOf = entry => entry?.toolCallId ?? entry?.actionHash;

    function groupApprovals(entries) {
        const groups = [];
        const at = new Map();
        for (const entry of entries) {
            const key = approvalKeyOf(entry);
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
    }

    /** 与 `groupApprovals(...).length` 逐字同口径，但不建二维数组（「共 N 条」只要个数）。 */
    function countApprovals(entries) {
        const keys = new Set();
        let keyless = 0;
        for (const entry of entries) {
            const key = approvalKeyOf(entry);
            if (key === undefined || key === null)
                keyless += 1;
            else
                keys.add(key);
        }
        return keys.size + keyless;
    }

    // 审计页刷新的两件事拆开做：
    //   ① 列表——只要最近 50 组，从最新分片往前读、够数就停；旧分片翻页时才读，读完不留。
    //   ② 计数——全账「共 N 条」与每会话条数。旧实现每次刷新都整份解析 12 段 / 32k 行
    //      （实测 395ms），账本越长越慢。这里改成正则粗算（不建对象，实测 30ms）＋脏标记缓存：
    //      台账没新写入就复用上次结果（0ms），有新写入就当场重算一次（约 240ms）——
    //      宁可这一下等，也不给人看旧数（定过：取后一条，不用先出来的那份）。
    let counts = null;
    let countsDirty = true;
    let segCache = { name: '', size: -1, mtimeMs: -1, entries: [] };
    const TOOL_CALL_RE = /"toolCallId":"([^"]*)"/;
    const ACTION_HASH_RE = /"actionHash":"([^"]*)"/;
    const SESSION_RE = /"sessionId":"([^"]*)"/;
    // 与 approvalKeyOf 同口径：toolCallId 优先，缺省回落 actionHash；两者都没有＝无编号行。
    const keyOfLine = line => {
        const call = TOOL_CALL_RE.exec(line);
        if (call !== null)
            return call[1];
        const hash = ACTION_HASH_RE.exec(line);
        return hash === null ? null : hash[1];
    };
    const sessionOfLine = line => {
        const hit = SESSION_RE.exec(line);
        return hit === null ? '' : hit[1];
    };
    // 一行算不算数：粗算不解析 JSON，只能按形状认。合法行是 `JSON.stringify(entry)`，
    // 必以 `}` 收尾；被掐断的半行（进程死在写入中途）收不了尾——`parseLines` 那边是靠
    // `JSON.parse` 抛错跳过的，这里没有解析，就用这个形状判据对齐，否则半行会被当成
    // 一条「无编号审批」多算一个（踩过：末行被截断时，计数比实际多一）。
    const completeLine = line => {
        const text = line.trim();
        return text.charCodeAt(0) === 123 && text.charCodeAt(text.length - 1) === 125;
    };
    function recount() {
        const keys = new Set();
        const sessions = new Map();
        let keyless = 0;
        const bump = sessionId => {
            if (sessionId !== '')
                sessions.set(sessionId, (sessions.get(sessionId) ?? 0) + 1);
        };
        for (const name of segmentFiles()) {
            let text;
            try {
                text = readFileSync(join(dir, name), 'utf8');
            }
            catch {
                continue;
            }
            for (const line of text.split('\n')) {
                if (line.trim() === '' || completeLine(line) === false)
                    continue;
                const key = keyOfLine(line);
                if (key === null) {
                    keyless += 1;
                    bump(sessionOfLine(line));
                    continue;
                }
                if (keys.has(key))
                    continue;
                keys.add(key);
                bump(sessionOfLine(line));
            }
        }
        counts = { total: keys.size + keyless, sessions };
        countsDirty = false;
    }
    function countsOf() {
        // 索引健康时计数从库里来（SQL count，毫秒级），不再逐段正则重扫。
        // 索引不可用则回退原来的 recount 缓存——两条路同口径，都按折卡键去重。
        if (indexReady()) {
            const stats = indexStats();
            if (stats !== null) {
                counts = stats;
                countsDirty = false;
                return counts;
            }
        }
        if (counts === null || countsDirty)
            recount();
        return counts;
    }
    // 只留最近读的那一段的解析结果：默认视图落在当前段，旧段按需读、读完不留。
    function readSegment(name) {
        let st;
        try {
            st = statSync(join(dir, name));
        }
        catch {
            return [];
        }
        if (segCache.name === name && segCache.size === st.size && segCache.mtimeMs === st.mtimeMs)
            return segCache.entries;
        let entries = [];
        try {
            entries = parseLines(readFileSync(join(dir, name), 'utf8'));
        }
        catch {
            entries = [];
        }
        if (name >= segCache.name)
            segCache = { name, size: st.size, mtimeMs: st.mtimeMs, entries };
        return entries;
    }
    // 新段在前，够 need 组就收手；再多读一段，保证「跨天那通调用」的行不被切成两张卡
    // （行是连续写入的，只可能跨相邻两段）。分组仍在收齐的这几段上统一做，口径与全量一致。
    // 每段先过筛选再数：会话标签要的「这个会话最近 200 张卡」得按这个会话数，
    // 按全账数会提前收手（读到的段够数了，属于本会话的却没几张）。
    function groupsNewestFirst(filters, need) {
        const names = segmentFiles()
            .filter(name => segmentOutsideRange(name, filters) === false)
            .sort();
        const picked = [];
        const keys = new Set();
        let keyless = 0;
        const absorb = rows => {
            for (const entry of rows) {
                const key = approvalKeyOf(entry);
                if (key === null || key === undefined)
                    keyless += 1;
                else
                    keys.add(key);
            }
        };
        for (let i = names.length - 1; i >= 0; i -= 1) {
            const rows = filterEntries(readSegment(names[i]), filters);
            picked.unshift(rows);
            absorb(rows);
            if (keys.size + keyless >= need + 1) {
                if (i - 1 >= 0)
                    picked.unshift(filterEntries(readSegment(names[i - 1]), filters));
                break;
            }
        }
        const entries = [];
        for (const rows of picked)
            entries.push(...rows);
        return groupApprovals(entries).reverse();
    }

    function query(filters = {}) {
        return withIndex(() => queryInner(filters));
    }
    function queryInner(filters = {}) {
        const offset = Number.isInteger(filters.offset) && filters.offset > 0 ? filters.offset : 0;
        const limit = Number.isInteger(filters.limit) && filters.limit > 0 ? Math.min(filters.limit, 500) : 50;
        const sessionId = typeof filters.sessionId === 'string' ? filters.sessionId.trim() : '';
        const keyword = typeof filters.q === 'string' ? filters.q.trim() : '';
        const hidden = Array.isArray(filters.hide)
            ? filters.hide.length > 0
            : (typeof filters.hide === 'string' && filters.hide.trim() !== '');
        // 会改变「匹配数」的筛选，一律走老的全量路：关键词／日期／隐藏项要跨全部字段判；
        // 分类／判定／层直接缩小集合，拿全账口径去报就是错数
        // （踩过：按分类筛出来的条数与页面报的对不上）。
        const narrowed = keyword !== '' || Number.isFinite(filters.from) || Number.isFinite(filters.to) || hidden === true
            || (typeof filters.category === 'string' && filters.category !== '')
            || (typeof filters.decision === 'string' && filters.decision !== '')
            || (typeof filters.layer === 'string' && filters.layer !== '');
        // 计数可以先不算：页面第一屏只要列表，计数另发一个轻请求补那两格（分片显示）。
        const wantCounts = filters.counts !== false;
        // 带 sessionId 时只需这一个会话的卡数（带索引 COUNT，毫秒级），
        // 不碰 indexStats 的全账 GROUP BY session——那会把每次会话查询拖成几百毫秒。
        const ready = wantCounts && indexReady();
        const total = ready ? (indexTotal() ?? countsOf().total) : null;
        const sessionCount = (ready && sessionId !== '') ? indexCount({ sessionId }) : null;
        const sessions = (ready && sessionCount === null && sessionId !== '')
            ? countsOf().sessions
            : null;
        // 取会话卡数：优先索引单会话 COUNT；退回 sessions 表；都没有才算 groups。
        const sessionMatched = (groupsLen) => {
            if (sessionCount !== null) return sessionCount;
            if (sessions !== null) return sessions.get(sessionId) ?? 0;
            return groupsLen;
        };
        // 索引快路：会话标签与任何带筛选的查询，先从库拿候选指针，再回主账精读原文，
        // 判定与分组仍走现有的 filterEntries／groupApprovals，口径与全量路逐字一致。
        // 全局无筛选仍走 groupsNewestFirst（只读最近几段，不必把所有行都精读一遍）。
        if ((narrowed || sessionId !== '') && indexReady()) {
            // 无关键词：SQL 直接按折卡键分页，只精读这一页的行（会话标签默认走这条）。
            // 有关键词：关键词是组级命中、要判正文，库里没有正文，退回全量候选精读再判。
            const paged = keyword === '' ? indexPagedRows(filters, offset, limit) : null;
            if (paged !== null) {
                const groups = groupApprovals(paged).reverse();
                return {
                    entries: groups.slice(0, limit).flatMap(group => group.slice().reverse()),
                    matched: wantCounts === false ? null : (sessionId === '' ? indexCount(filters) ?? groups.length : sessionMatched(groups.length)),
                    total,
                    segments: segmentFiles().length,
                };
            }
            const rows = indexCandidateRows(filters);
            if (rows !== null) {
                const entries = readIndexedBatch(rows);
                // entries 按 seq 升序，与 readAll 的段序＋行序一致；下面的筛选／分组同全量路。
                const groups = groupApprovals(filterEntries(entries, filters)).reverse();
                return {
                    entries: groups.slice(offset, offset + limit).flatMap(group => group.slice().reverse()),
                    matched: wantCounts === false ? null : (sessionId === '' ? groups.length : sessionMatched(groups.length)),
                    total,
                    segments: segmentFiles().length,
                };
            }
        }
        if (narrowed) {
            const groups = groupApprovals(filterEntries(readAll(filters), filters)).reverse();
            return {
                entries: groups.slice(offset, offset + limit).flatMap(group => group.slice().reverse()),
                matched: groups.length,
                total,
                segments: segmentFiles().length,
            };
        }
        // 无筛选＝全账；会话标签＝这一本账（计数按会话缓存，不用回读旧段）。
        const matched = wantCounts === false ? null : (sessionId === '' ? total : sessionMatched(0));
        const groups = groupsNewestFirst(filters, offset + limit);
        return {
            entries: groups.slice(offset, offset + limit).flatMap(group => group.slice().reverse()),
            matched,
            total,
            segments: segmentFiles().length,
        };
    }

    /** 只要计数：页面第二段请求用，回得比整页快得多（不读条目、不分组）。 */
    function countsFor(filters = {}) {
        return withIndex(() => countsForInner(filters));
    }
    function countsForInner(filters = {}) {
        const sessionId = typeof filters.sessionId === 'string' ? filters.sessionId.trim() : '';
        if (indexReady()) {
            // 会话审计页只要「这一会话几张卡」＋「全账几张卡」两个数。
            // 各自都是一次带索引的 COUNT(DISTINCT)，毫秒级；绝不为此做全账 GROUP BY session。
            const matched = sessionId === '' ? null : indexCount({ sessionId });
            const total = indexTotal();
            if (matched !== null && total !== null)
                return {
                    matched: sessionId === '' ? total : matched,
                    total,
                    segments: segmentFiles().length,
                    origins: indexOrigins(sessionId),
                };
        }
        // 索引不可用才回退老路（全量 recount），两条路同口径。
        const { total, sessions } = countsOf();
        return {
            matched: sessionId === '' ? total : (sessions.get(sessionId) ?? 0),
            total,
            segments: segmentFiles().length,
            origins: [],
        };
    }

    function exportText(filters = {}, format = 'jsonl') {
        const rows = filterEntries(readAll(filters), filters);
        if (format === 'md')
            return `${rows.map(renderEntry).join('\n')}\n`;
        return `${rows.map(entry => JSON.stringify(entry)).join('\n')}\n`;
    }

    // verify 的段内结论＝这一段字节的纯函数 ⇒ 文件 sha256 逐字没变就能原样复用
    //（已封段不再变＝命中；当天段每次新写入都变＝不命中，照旧全走这一段）。
    // 不能复用的只有**段与段的接头**：那比的是前一段的链尾 ⇒ 命中分支照样现比。
    // 缓存被伪造也不比全量重走更弱：篡改者要连文件带缓存写成自洽的一条新链，
    // 而全量 verify 对「整条链被一致改写」同样查不出（没有外部锚）。
    function readVerifyCache() {
        let raw;
        try {
            raw = readFileSync(verifyCachePath, 'utf8');
        }
        catch {
            return { raw: undefined, segments: {} };
        }
        try {
            const parsed = JSON.parse(raw);
            if (parsed?.version !== VERIFY_CACHE_VERSION || (parsed.segments ?? null) === null)
                return { raw: undefined, segments: {} };
            return { raw, segments: parsed.segments };
        }
        catch {
            return { raw: undefined, segments: {} };
        }
    }

    function writeVerifyCache(previousRaw, segments) {
        const text = JSON.stringify({ version: VERIFY_CACHE_VERSION, segments });
        if (previousRaw === text)
            return;
        try {
            // 先落临时文件再改名 ⇒ 读者只会看到整份旧或整份新（同 append 的写法）。
            const tmp = `${verifyCachePath}.tmp`;
            writeFileSync(tmp, text);
            renameSync(tmp, verifyCachePath);
        }
        catch {
            // 加速件写不进去就这次不缓存，verify 的结论不受影响。
        }
    }

    function verify() {
        const issues = [];
        const files = segmentFiles();
        const manifest = new Map();
        try {
            for (const record of parseLines(readFileSync(manifestPath, 'utf8')))
                if (typeof record?.segment === 'string')
                    manifest.set(record.segment, record);
        }
        catch {
            // A missing manifest is reported per segment below.
        }
        const ordered = [...new Set([...manifest.keys(), ...files])]
            .sort((left, right) => segmentOrder(left).localeCompare(segmentOrder(right)));
        const cache = readVerifyCache();
        const nextSegments = {};
        let reused = 0;
        let prevHash = GENESIS;
        let prevSequence = 0;
        let lines = 0;
        // 尾指针要跟**落盘的** state.json 比，不能跟本实例内存里的指针比——
        // 多实例交错写时内存指针天然落后一格，那样比出来的是假阳性（我自己第一版就踩了）。
        // 它取决于 state.json 的当下内容，不是段字节的函数 ⇒ **两条路径都现查，绝不进缓存**。
        const tailCheck = (name, last) => {
            if (last === null || last === undefined)
                return;
            let persisted;
            try {
                persisted = JSON.parse(readFileSync(statePath, 'utf8'));
            }
            catch {
                return;
            }
            if (persisted?.currentSegment !== name || !Number.isFinite(persisted.sequence))
                return;
            // 尾指针与文件末尾对不上＝有人半路写坏了（末行被截断、外部改过段文件、
            // 或 state.json 没写成功）。这一格只有在这里查得出来，序号连续性查不到"最后一条"。
            if (last.sequence !== persisted.sequence || last.hash !== persisted.lastHash)
                issues.push({
                    type: 'tail-pointer-mismatch', segment: name,
                    expected: `${persisted.sequence}/${String(persisted.lastHash).slice(0, 8)}`,
                    actual: `${last.sequence}/${String(last.hash).slice(0, 8)}`,
                });
        };
        // 段间接头＝本段第一条接不接得上**前一段的链尾**。它不是本段字节的函数
        //（前一段被改写时接头就变了）⇒ 命中缓存也现比，且绝不写进缓存的 issues。
        // 必须在走链之前调用：走链会把 prev 推进到本段末尾。
        const linkCheck = (name, head) => {
            if (head === null || head === undefined)
                return;
            if (head.sequence !== prevSequence + 1)
                issues.push({ type: 'sequence-gap', segment: name, sequence: head.sequence, expected: prevSequence + 1 });
            if (head.prevHash !== prevHash)
                issues.push({ type: 'prev-hash-mismatch', segment: name, sequence: head.sequence });
        };
        for (const name of ordered) {
            const path = join(dir, name);
            const record = manifest.get(name);
            if (!existsSync(path)) {
                if (record?.event === 'retention-pruned') {
                    prevHash = record.lastHash ?? prevHash;
                    prevSequence = record.lastSequence ?? prevSequence;
                    continue;
                }
                if (record?.event !== 'audit-cleared')
                    issues.push({ type: 'missing-segment', segment: name });
                continue;
            }
            // 一次 read 喂两件事（段指纹与逐行走链），不再读两遍整段。
            const buffer = readFileSync(path);
            const sha = sha256(buffer);
            const memo = cache.segments[name];
            const segIssues = [];
            let count;
            let first;
            let last;
            if (memo?.fileSha256 === sha) {
                count = memo.count;
                first = memo.first;
                last = memo.last;
                linkCheck(name, first);
                issues.push(...(memo.issues ?? []));
                nextSegments[name] = memo;
                reused += 1;
            }
            else {
                const raw = buffer.toString('utf8');
                // 坏行以前只被 `parseLines` 悄悄丢掉：丢掉的那行若是段尾最后一条，
                // 序号没有"下一行"去跳、哈希也没人算 ⇒ `verify.ok` 照样为真，账面看起来是完整的
                //（F14）。这里逐行数一次原始行，把解析不出来的行按位置报出来，
                // 并把它计入"这一段少了多少条"。
                let position = 0;
                for (const line of raw.split('\n')) {
                    position += 1;
                    if (line.trim() === '')
                        continue;
                    try {
                        JSON.parse(line);
                    }
                    catch {
                        segIssues.push({ type: 'corrupt-line', segment: name, line: position });
                    }
                }
                const entries = parseLines(raw);
                count = entries.length;
                first = count > 0 ? { sequence: entries[0].sequence, prevHash: entries[0].prevHash } : null;
                last = count > 0 ? { sequence: entries[count - 1].sequence, hash: entries[count - 1].hash } : null;
                linkCheck(name, first);
                let index = 0;
                for (const entry of entries) {
                    // 段首那条已由 linkCheck 比过（跨段事实，不进缓存）；
                    // 段内每条比的是本文件自己记的 prevHash／hash＝本段字节的纯函数 ⇒ 进缓存。
                    if (index > 0) {
                        if (entry.sequence !== prevSequence + 1)
                            segIssues.push({ type: 'sequence-gap', segment: name, sequence: entry.sequence, expected: prevSequence + 1 });
                        if (entry.prevHash !== prevHash)
                            segIssues.push({ type: 'prev-hash-mismatch', segment: name, sequence: entry.sequence });
                    }
                    if (chainHash(entry.prevHash, bodyTextOf(entry)) !== entry.hash)
                        segIssues.push({ type: 'hash-mismatch', segment: name, sequence: entry.sequence });
                    prevHash = entry.hash;
                    prevSequence = entry.sequence;
                    index += 1;
                }
                issues.push(...segIssues);
                nextSegments[name] = { fileSha256: sha, count, first, last, issues: segIssues };
            }
            if (record?.event === 'segment-closed') {
                if (sha !== record.fileSha256)
                    issues.push({ type: 'manifest-sha256', segment: name });
                if (count !== record.entryCount)
                    issues.push({ type: 'manifest-count', segment: name, expected: record.entryCount, actual: count });
                if (last?.hash !== record.lastHash)
                    issues.push({ type: 'manifest-last-hash', segment: name });
            }
            tailCheck(name, last);
            lines += count;
            if (last !== null && last !== undefined) {
                prevHash = last.hash;
                prevSequence = last.sequence;
            }
        }
        writeVerifyCache(cache.raw, nextSegments);
        // 「链在第 N 处断了」要的是**序号**：界面读 `chain.brokenAt`，而这个字段此前
        // 从没被产出过（坏的时候永远显示 `?`）。三类断链里取第一条命中的序号。
        // 索引是 per-store 的内存派生副本：多实例/接力下某个实例只看过自己写行，
        // 不能拿它跟主账行数比（会误报）。一致性改由 indexReady 的水位重建保证，
        // verify 只管主账。
        const broken = issues.find(issue => issue.type === 'sequence-gap'
            || issue.type === 'prev-hash-mismatch' || issue.type === 'hash-mismatch');
        return {
            ok: issues.length === 0,
            issues: issues.slice(0, 20),
            brokenAt: broken?.sequence ?? null,
            lines,
            segments: files.length,
            verifyReused: reused,
        };
    }

    function clear() {
        const files = segmentFiles();
        const entries = readAll();
        const previous = { entries: entries.length, segments: files.length, lastSequence: state.sequence, lastHash: state.lastHash };
        for (const name of files) {
            try {
                rmSync(join(dir, name), { force: true });
            }
            catch {
                // A locked segment stays; the cleared marker still records intent.
            }
        }
        // The manifest belongs to the cleared chain; a lone marker keeps the
        // fact (counts + tail hash) without leaving verify chasing dead files.
        try {
            rmSync(manifestPath, { force: true });
        }
        catch {
            // Manifest is best effort.
        }
        appendManifest({
            event: 'audit-cleared',
            clearedSegments: files,
            clearedEntries: previous.entries,
            lastSequence: previous.lastSequence,
            lastHash: previous.lastHash,
        });
        state = { sequence: 0, lastHash: GENESIS, currentSegment: undefined, closedSegments: [] };
        saveState();
        // 清空主账后索引一并清空；紧随其后的 audit.clear 行会作为新账第一行在下次查询时重建。
        withIndex(() => {
            try {
                indexDb?.exec('DELETE FROM entries');
                indexDb?.exec('DELETE FROM meta');
            }
            catch { /* 索引失败不挡清空；下次查询校验失配会重建 */ }
        });
        indexBuilt = false; // 基线作废，下次查询从清空后的主账重建，防止空库被当成健康
        statsCache = null;
        totalCache = null;
        append({
            category: 'audit',
            eventType: 'audit.clear',
            decision: 'info',
            layer: 'human',
            clearedEntries: previous.entries,
            clearedSegments: previous.segments,
            message: `清空本机审计：${previous.entries} 条 / ${previous.segments} 段（清空前链尾 ${String(previous.lastHash).slice(0, 12)}…）`,
        });
    }

    /** Import a pre-0.5 single-file ledger, keeping its bytes as evidence. */
    function migrateLegacy(legacyPath) {
        try {
            if (!existsSync(legacyPath))
                return { ok: true, imported: 0 };
            const buffer = readFileSync(legacyPath);
            const rows = parseLines(buffer.toString('utf8'));
            const sha = sha256(buffer);
            let imported = 0;
            for (const row of rows) {
                const mapped = mapLegacyRow(row);
                if (mapped === undefined)
                    continue;
                const written = append(mapped);
                if (written.ok !== false)
                    imported += 1;
            }
            append({
                category: 'lifecycle',
                eventType: 'lifecycle.migrate',
                decision: 'info',
                layer: 'lifecycle',
                legacySha256: sha,
                legacyLines: rows.length,
                imported,
                message: `导入旧台账 ${imported} 条（原文件 sha256 ${sha.slice(0, 12)}…）`,
            });
            const legacyDir = join(dir, 'legacy');
            mkdirSync(legacyDir, { recursive: true });
            renameSync(legacyPath, join(legacyDir, `decisions-${dayStamp(now())}-${sha.slice(0, 8)}.jsonl`));
            return { ok: true, imported, legacyLines: rows.length, sha256: sha };
        }
        catch (error) {
            return { ok: false, reason: String(error?.message ?? error) };
        }
    }

    return {
        paths: { dir, statePath, manifestPath },
        append,
        query,
        // 只算数：页面「统计中」那两格的第二段请求（分片显示）。
        counts: countsFor,
        exportText,
        verify,
        clear,
        prune,
        migrateLegacy,
        // A14 新增：写侧终态供上层判"要不要转人工"（判据 6）；按次调用配对四类出口（判据 7）。
        writable: isWritable,
        writableState: () => ({ writable: isWritable(), failure }),
        entriesByCallId,
    };
}

function mapLegacyRow(row) {
    if (row === null || typeof row !== 'object')
        return undefined;
    const timestamp = Number.isFinite(row.at) ? row.at : undefined;
    if (row.event === 'boot') {
        return {
            timestamp,
            category: 'lifecycle',
            eventType: 'lifecycle.boot',
            decision: 'info',
            layer: 'lifecycle',
            message: typeof row.summary === 'string' ? row.summary : '启动',
            source: 'migration',
            legacySequence: row.sequence,
        };
    }
    if (row.event === 'human-answer') {
        return {
            timestamp,
            category: 'approval',
            eventType: 'approval.answer',
            decision: row.outcome === 'approved' ? 'approved' : 'rejected',
            layer: 'human',
            toolName: row.toolName,
            message: typeof row.summary === 'string' ? row.summary : undefined,
            source: 'migration',
            legacySequence: row.sequence,
        };
    }
    if (row.event !== 'decision')
        return undefined;
    const outcome = String(row.outcome ?? '');
    const decision = outcome.startsWith('unable:') ? 'failed'
        : outcome === 'block' ? 'blocked'
            : outcome === 'ask' ? 'ask' : 'allowed';
    return {
        timestamp,
        category: 'tool',
        eventType: `tool.${decision}`,
        decision,
        layer: row.decidedBy === 'ai' ? 'deep' : 'floor',
        toolName: row.toolName,
        commandPreview: typeof row.action === 'string' ? row.action : undefined,
        grant: row.grant,
        reasons: Array.isArray(row.reasons) ? row.reasons : [],
        targets: Array.isArray(row.targets) ? row.targets : [],
        decidedBy: row.decidedBy,
        reasonCode: row.reasonCode,
        durationMs: row.durationMs,
        message: typeof row.summary === 'string' ? row.summary : undefined,
        source: 'migration',
        legacySequence: row.sequence,
    };
}

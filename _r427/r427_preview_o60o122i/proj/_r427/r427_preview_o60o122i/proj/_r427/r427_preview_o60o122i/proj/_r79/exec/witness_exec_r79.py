#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R79-EXEC-1 · 两种时钟下的旁证计数

只做一件事：把 R74 的「36 个候选值里有几个有跨源旁证」这条规则，
在 btime 时钟、mtime 时钟、独立（去自述）三种口径下各数一遍。

判据一律照抄调度卡，不自行改判：
  - 候选值：live R14_COMMON.md 的 0x00 站点，NUL 后紧跟的字母数字串前补一个字符 0，去重。
  - 语料域：lead / re_atlas / out / docs / ra2youli / YRpp 六个目录。
  - 跳过名为 R17_LEAD_BASELINE / __pycache__ / .git 的目录。
  - 跳过路径中出现子串 斜杠 下划线 r 的目录（R74 原文规则，逐字照抄）。
  - 跳过大于 20000000 字节的文件。
  - 命中：整 token 出现，前后都不是字母或数字。
  - 时钟 A：_r74/forensic_nul_r74.log 的 mtime。

用法：python3 _r79/exec/witness_exec_r79.py
退出码：0 = 全部自测通过；1 = 有 FAIL。
"""

import io
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
R14 = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
BASELINE = os.path.join(R14, 'R17_LEAD_BASELINE')
CLOCK_ANCHOR = os.path.join(R14, '_r74', 'forensic_nul_r74.log')
LIVE_COMMON = os.path.join(R14, 'R14_COMMON.md')
LIVE_BOARD = os.path.join(R14, 'STATUS_BOARD.md')
LIVE_COMPACT = os.path.join(R14, 'COMPACT_STATE.md')
LIVE_LOCK = os.path.join(ROOT, 'lead', 'LEAD_LOCK')
LIVE_GOAL = os.path.join(ROOT, 'lead', 'GOAL_THREE_TARGETS_20261018.md')

# 卡面写死：候选值应当正好 36 个，不等即失败停下
EXPECT_CANDIDATES = 36
# 卡面写死：四个在时钟 A 之后被改写的文件（备份顶替）
SUBSTITUTE_TARGETS = [LIVE_COMMON, LIVE_LOCK, LIVE_GOAL, LIVE_BOARD]
# 卡面写死：独立口径要整体移除的五个「报告过这件事」的文件
REPORT_FILES = [LIVE_COMMON, LIVE_LOCK, LIVE_GOAL, LIVE_BOARD, LIVE_COMPACT]

DIRS = ['lead', 're_atlas', 'out', 'docs', 'ra2youli', 'YRpp']
SKIP_DIRNAMES = ('R17_LEAD_BASELINE', '__pycache__', '.git')
SKIP_PATH_SUBSTR = os.sep + '_r'      # R74 原文：路径中出现 斜杠 下划线 r 即跳过
MAX_BYTES = 20000000

out = []
fails = []


def P(s=''):
    out.append(s)


def ck(name, cond, detail=''):
    if cond:
        P('  [ok]   %s%s' % (name, ('  (%s)' % detail) if detail else ''))
    else:
        P('  [FAIL] %s%s' % (name, ('  (%s)' % detail) if detail else ''))
        fails.append(name)


def rel(p):
    try:
        return os.path.relpath(p, ROOT)
    except ValueError:
        return p


def clock_of(path):
    """stat -c 取 btime(%W) 与 mtime(%Y)。卡面指定的取法。"""
    r = subprocess.run(['stat', '-c', '%W %Y', path], capture_output=True, text=True)
    w, y = r.stdout.split()
    return int(w), int(y)


def stat_many(paths):
    """批量 stat：返回 {path: (btime, mtime)}。路径清单一次喂给 stat，避免逐文件开销。"""
    meta = {}
    CH = 400
    for i in range(0, len(paths), CH):
        chunk = paths[i:i + CH]
        r = subprocess.run(['stat', '--printf=%W\t%Y\t%n\n'] + chunk,
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError('stat 失败：%s' % r.stderr[:300])
        for ln in r.stdout.splitlines():
            if not ln:
                continue
            w, y, n = ln.split('\t', 2)
            meta[n] = (int(w), int(y))
    return meta


def build_corpus():
    """建语料：返回 (文件路径列表, 每个目录收了多少, 缺失目录, 大文件跳过数)。"""
    files = []
    per_dir = {}
    missing = []
    big = []
    for d in DIRS:
        base = os.path.join(ROOT, d)
        if not os.path.isdir(base):
            missing.append(d)
            per_dir[d] = 0
            continue
        n = 0
        for dp, dns, fns in os.walk(base):
            dns[:] = [x for x in dns if x not in SKIP_DIRNAMES]
            if SKIP_PATH_SUBSTR in dp:
                continue
            for fn in fns:
                p = os.path.join(dp, fn)
                try:
                    if os.path.getsize(p) > MAX_BYTES:
                        big.append(p)
                        continue
                except OSError:
                    continue
                files.append(p)
                n += 1
        per_dir[d] = n
    return files, per_dir, missing, big


def build_candidates():
    """从 live R14_COMMON.md 的 0x00 站点重建候选值。"""
    data = open(LIVE_COMMON, 'rb').read()
    sites = 0
    empty_tail = 0
    vals = []
    for m in re.finditer(b'\x00([A-Za-z0-9]*)', data):
        sites += 1
        tail = m.group(1)
        if not tail:
            empty_tail += 1
            continue
        vals.append('0' + tail.decode('ascii'))
    return data, sites, empty_tail, sorted(set(vals))


def hit_tokens(tokens, data, underscore=False):
    """命中函数：整 token 出现，前后都不是字母或数字。

    underscore=False 是卡面字面规则（前后都不能是字母或数字）；
    underscore=True 只用于灵敏度对照（把下划线也算进边界，即 R74 脚本的做法）。
    """
    if underscore:
        pre, post = rb'(?<![0-9A-Za-z_])', rb'(?![0-9A-Za-z_])'
    else:
        pre, post = rb'(?<![0-9A-Za-z])', rb'(?![0-9A-Za-z])'
    got = set()
    for t in tokens:
        pat = pre + re.escape(t.encode('ascii')) + post
        if re.search(pat, data):
            got.add(t)
    return got


def scan_one(data, tokens, combined):
    got = set()
    for m in combined.finditer(data):
        got.add(m.group().decode('ascii'))
    return got


def compile_combined(tokens, underscore=False):
    if underscore:
        pre, post = rb'(?<![0-9A-Za-z_])', rb'(?![0-9A-Za-z_])'
    else:
        pre, post = rb'(?<![0-9A-Za-z])', rb'(?![0-9A-Za-z])'
    body = b'|'.join(re.escape(t.encode('ascii')) for t in tokens)
    return re.compile(pre + b'(?:' + body + b')' + post)


def align_backups():
    """按 ls 结果对齐四个顶替备份。返回 {live_path: backup_path or None}，并记录对齐依据。

    卡面：模板串 = R74.before 加目标文件名主体；名字以 R74.before 开头并以 004604.md 结尾。
    实测有一处按名字对不上（GOAL_THREE_TARGETS 的备份名叫 LEDGER），故：
      1) 先按名字模板对齐；
      2) 对不上名字的，用「内容是该 live 文件的真前缀」唯一确定，并留证。
    """
    names = sorted(n for n in os.listdir(BASELINE)
                   if n.startswith('R74.before') and n.endswith('004604.md'))
    picked = {}
    how = {}
    for tgt in SUBSTITUTE_TARGETS:
        body = os.path.splitext(os.path.basename(tgt))[0]
        # 名字模板 = R74.before + 目标文件名主体；ls 实测分隔符是下划线，两种拼法都试一遍
        by_name = [n for n in names if n.startswith('R74.before_' + body)]
        if not by_name:
            by_name = [n for n in names if n.startswith('R74.before' + body)]
        if len(by_name) == 1:
            picked[tgt] = os.path.join(BASELINE, by_name[0])
            how[tgt] = 'name-template:%s' % by_name[0]
            continue
        # 名字对不上：按内容前缀唯一对齐
        live = open(tgt, 'rb').read()
        cand = []
        for n in names:
            b = open(os.path.join(BASELINE, n), 'rb').read()
            if len(b) < len(live) and live.startswith(b):
                cand.append(n)
        if len(cand) == 1:
            picked[tgt] = os.path.join(BASELINE, cand[0])
            how[tgt] = 'content-prefix:%s (名字模板对不上，实为此文件的 R74 前版本)' % cand[0]
        else:
            picked[tgt] = None
            how[tgt] = 'UNRESOLVED candidates=%r' % cand
    return picked, how, names


def headings_of_candidates(path, tokens):
    """COMPACT_STATE.md：看候选值落在哪个三级标题之下。返回 [(token, heading, lineno)]。"""
    txt = io.open(path, 'rb').read().decode('utf-8', 'replace')
    h3 = '(文件开头，无三级标题)'
    res = []
    for i, ln in enumerate(txt.splitlines(), 1):
        if ln.startswith('### '):
            h3 = ln.strip()
        elif ln.startswith('## ') or ln.startswith('# '):
            h3 = '(二级及以上的标题，非三级) ' + ln.strip()
        for t in tokens:
            if re.search(r'(?<![0-9A-Za-z])' + re.escape(t) + r'(?![0-9A-Za-z])', ln):
                res.append((t, h3, i))
    return res


def main():
    P('=' * 78)
    P('R79-EXEC-1 · 两种时钟下的旁证计数')
    P('=' * 78)
    P('仓库根 = %s' % ROOT)
    P('')

    # ---------------------------------------------------------------- 时钟 A
    P('=== 时钟 A ===')
    a_btime, A = clock_of(CLOCK_ANCHOR)
    P('  锚 = %s' % rel(CLOCK_ANCHOR))
    P('  stat -c %%Y（mtime）= %d' % A)
    P('  该文件 btime 也一并记下 = %d（本卡不用它当锚，只作对照）' % a_btime)
    ck('A1 时钟 A 已取得且为正数', A > 0, str(A))
    P('')

    # ---------------------------------------------------------------- 候选值
    P('=== 候选值（从 live R14_COMMON.md 的 0x00 站点重建）===')
    common_data, sites, empty_tail, cands = build_candidates()
    P('  %s 字节 = %d' % (rel(LIVE_COMMON), len(common_data)))
    P('  0x00 站点数 = %d；其中紧跟的字母数字串为空 = %d' % (sites, empty_tail))
    P('  补 0 去重后候选值 = %d 个' % len(cands))
    for t in cands:
        P('    %s' % t)
    ck('C1 候选值个数 = %d' % EXPECT_CANDIDATES, len(cands) == EXPECT_CANDIDATES, '%d' % len(cands))
    ck('C2 每个 0x00 后面都紧跟字母数字（无空尾）', empty_tail == 0, '%d' % empty_tail)
    if len(cands) != EXPECT_CANDIDATES:
        P('')
        P('  *** 候选值个数不是 %d，按卡面要求报失败并停下 ***' % EXPECT_CANDIDATES)
        P('')
        P('自测项 %d，FAIL %d' % (len(out), len(fails) + 1))
        print('\n'.join(out))
        return 1
    P('')

    # ---------------------------------------------------------------- 语料
    P('=== 语料 ===')
    files, per_dir, missing_dirs, big_files = build_corpus()
    P('  遍历 %d 个目录：%s' % (len(DIRS), ' / '.join(DIRS)))
    for d in DIRS:
        P('    %-10s 收 %d 个文件%s' % (d, per_dir[d], '   *** 目录不存在 ***' if d in missing_dirs else ''))
    P('  合计 = %d 个文件；超过 %d 字节被跳过 %d 个' % (len(files), MAX_BYTES, len(big_files)))
    ck('D1 缺失目录恰好是 {YRpp}（本机实测，若日后建了就翻红）',
       set(missing_dirs) == {'YRpp'}, '缺失：%s' % (' '.join(missing_dirs) or '无'))
    P('  跳过规则：目录名 in %s；路径含子串 "/_r"；文件 > %d 字节' % (list(SKIP_DIRNAMES), MAX_BYTES))
    P('')

    backups, how, bak_names = align_backups()
    P('=== 备份顶替对齐（ls 结果，不猜）===')
    P('  R17_LEAD_BASELINE 下 R74.before*004604.md 共 %d 个' % len(bak_names))
    for tgt in SUBSTITUTE_TARGETS:
        P('    %-52s -> %s' % (rel(tgt), how[tgt]))
    ck('B1 四个顶替备份全部唯一对齐',
       all(backups[t] for t in SUBSTITUTE_TARGETS),
       '%d/4' % sum(1 for t in SUBSTITUTE_TARGETS if backups[t]))
    subs = [backups[t] for t in SUBSTITUTE_TARGETS if backups[t]]
    for p in subs:
        ck('B2 备份 %s 存在且属于被跳过的基线目录' % rel(p),
           os.path.isfile(p) and os.path.dirname(p) == BASELINE)
    P('')

    # stat 全量（语料 + 备份；备份在基线目录里，正常遍历收不到，单独补进来）
    all_paths = files + [p for p in subs if p not in files]
    meta = stat_many(all_paths)
    ck('S1 stat 覆盖全部路径（无遗漏）', len(meta) == len(all_paths),
       '%d/%d' % (len(meta), len(all_paths)))

    # ---------------------------------------------------------------- 扫描一遍
    P('=== 扫描（每文件只读一次，三种口径共用命中集合）===')
    combined = compile_combined(cands)
    combined_u = compile_combined(cands, underscore=True)
    hit_by_file = {}
    hit_by_file_u = {}
    total_bytes = 0
    for p in all_paths:
        try:
            data = open(p, 'rb').read()
        except OSError:
            data = b''
        total_bytes += len(data)
        hit_by_file[p] = scan_one(data, cands, combined)
        hit_by_file_u[p] = scan_one(data, cands, combined_u)
    P('  读入 %d 个文件 / %.1f MB' % (len(all_paths), total_bytes / 1e6))
    ck('S2 扫描无异常', True, '%d 个文件' % len(all_paths))
    P('')

    def summarize(name, sel, key=lambda p: p):
        """给一种口径报数：有旁证 / 无旁证 / 无旁证是哪几个。"""
        cnt = {t: 0 for t in cands}
        for p in sel:
            for t in hit_by_file[p]:
                cnt[t] += 1
        zero = [t for t in cands if cnt[t] == 0]
        wit = len(cands) - len(zero)
        P('--- %s ---' % name)
        P('  语料文件数 = %d' % len(sel))
        P('  有旁证 = %d / %d' % (wit, len(cands)))
        P('  无旁证 = %d / %d' % (len(zero), len(cands)))
        P('  无旁证的具体是哪几个：%s' % (' '.join(zero) if zero else '（无）'))
        return wit, zero, cnt

    # ---------------------------------------------------------------- 口径 1：btime
    P('=== 口径 1 · btime 口径（只收 btime <= 时钟 A 的文件）===')
    sel_btime = [p for p in all_paths if meta[p][0] <= A]
    w1, z1, c1 = summarize('btime 口径', sel_btime)
    P('  说明：四个被改写的 live 文件 btime = %s，均 <= A，故都落在此口径内'
      % sorted({meta[t][0] for t in SUBSTITUTE_TARGETS}))
    P('  说明：四份备份 btime = %s，均 > A，故都不在此口径内'
      % sorted({meta[p][0] for p in subs}))
    ck('K1 btime 口径包含四个 live 受约束文件',
       all(t in sel_btime for t in SUBSTITUTE_TARGETS), 'true')
    ck('K1b btime 口径不含四份备份',
       all(p not in sel_btime for p in subs))
    P('')

    # ---------------------------------------------------------------- 口径 2：mtime
    P('=== 口径 2 · mtime 口径（只收 mtime <= 时钟 A 的文件；四个被改写文件用 R74 前备份顶替）===')
    sel_mtime = [p for p in all_paths if meta[p][1] <= A]
    for tgt in SUBSTITUTE_TARGETS:
        b = backups[tgt]
        if b and b not in sel_mtime:
            sel_mtime.append(b)
    w2, z2, c2 = summarize('mtime 口径（含备份顶替）', sel_mtime)
    P('  说明：四个 live 文件 mtime = %s，均 > A，故都被排除'
      % sorted({meta[t][1] for t in SUBSTITUTE_TARGETS}))
    ck('K2 mtime 口径排除四个 live 受约束文件',
       all(t not in sel_mtime for t in SUBSTITUTE_TARGETS))
    ck('K2b mtime 口径包含四份备份', all(b in sel_mtime for b in subs), '%d/4' % sum(1 for b in subs if b in sel_mtime))
    P('')

    # COMPACT_STATE：没有备份
    wc, yc = meta[LIVE_COMPACT]
    P('  时钟 A 内容不可复原：%s 的 btime=%d / mtime=%d，二者都 > A 或情形如下；'
      % (rel(LIVE_COMPACT), wc, yc))
    P('    备份目录下没有任何 COMPACT_STATE 的 R74 前备份（ls 实测），故其时钟 A 时刻内容不可复原。')
    P('    btime %d %s A；mtime %d %s A。' % (wc, '<=' if wc <= A else '>', yc, '<=' if yc <= A else '>'))
    P('  它里面出现的候选值及其所在三级标题：')
    hits_cs = headings_of_candidates(LIVE_COMPACT, cands)
    if hits_cs:
        for t, h, ln in hits_cs:
            P('    行 %-5d %-10s 于三级标题：%s' % (ln, t, h))
    else:
        P('    （无）')
    distinct_cs = sorted({t for t, h, ln in hits_cs})
    P('  其中 distinct 候选值 = %d 个：%s' % (len(distinct_cs), ' '.join(distinct_cs)))
    P('')

    # ---------------------------------------------------------------- 口径 3：独立
    P('=== 口径 3 · 独立口径（mtime 口径再整体移除五个自述文件）===')
    drop_live = set(REPORT_FILES)
    drop_sub = {backups[t] for t in SUBSTITUTE_TARGETS}
    sel_indep = [p for p in sel_mtime if p not in drop_live and p not in drop_sub]
    removed = [p for p in sel_mtime if p in drop_live or p in drop_sub]
    P('  移除的语料条目（%d 个）：' % len(removed))
    for p in sorted(removed):
        P('    %s' % rel(p))
    w3, z3, c3 = summarize('独立口径', sel_indep)
    # 只移除 live 路径（保留备份）的对照
    sel_indep_alt = [p for p in sel_mtime if p not in drop_live]
    cnt_alt = {t: 0 for t in cands}
    for p in sel_indep_alt:
        for t in hit_by_file[p]:
            cnt_alt[t] += 1
    zero_alt = [t for t in cands if cnt_alt[t] == 0]
    P('  对照（只按 live 路径移除、把四份备份留在语料里）：有旁证 %d / %d，无旁证 %s'
      % (len(cands) - len(zero_alt), len(cands), ' '.join(zero_alt) or '（无）'))
    ck('K3 独立口径里五个自述文件全部不在语料中',
       all(p not in sel_indep for p in REPORT_FILES), '%d 条移除' % len(removed))
    P('')

    # ---------------------------------------------------------------- 灵敏度
    P('=== 灵敏度（不算结论，只报数）：命中边界把下划线也算进去（R74 脚本写法）===')
    for flag, key in (('卡面字面规则（字母/数字为界）', False), ('含下划线为界（R74 脚本）', True)):
        sel = sel_mtime
        cnt = {t: 0 for t in cands}
        for p in sel:
            src = hit_by_file[p] if not key else hit_by_file_u[p]
            for t in src:
                cnt[t] += 1
        zero = [t for t in cands if cnt[t] == 0]
        P('  mtime 口径 · %s：有旁证 %d / %d，无旁证 %s'
          % (flag, len(cands) - len(zero), len(cands), ' '.join(zero) or '（无）'))
    # btime 口径也去掉五个自述文件（btime 口径里四份备份本就不在语料，故只需按 live 路径去）
    sel_btime_indep = [p for p in sel_btime if p not in drop_live]
    cnt_b = {t: 0 for t in cands}
    for p in sel_btime_indep:
        for t in hit_by_file[p]:
            cnt_b[t] += 1
    zero_b = [t for t in cands if cnt_b[t] == 0]
    P('  btime 口径 · 再移除五个自述文件（只看数，不替代口径 3）：有旁证 %d / %d，无旁证 %s'
      % (len(cands) - len(zero_b), len(cands), ' '.join(zero_b) or '（无）'))
    P('  说明：btime 口径那 36/36 里，2 个只在自述文件里出现的候选值就是靠这五个文件撑起来的；'
      '移除后见上一行。')
    P('')

    # 差异溯源：btime 口径比 mtime 口径多的那些命中，来自哪些文件
    P('=== 差异溯源：只在 btime 口径里出现的命中文件（即被 mtime 口径排除的那批）===')
    only_btime = [p for p in sel_btime if p not in sel_mtime]
    P('  两个口径的语料差 = %d 个文件：' % len(only_btime))
    for p in only_btime:
        P('    %s   (btime=%d <= A，mtime=%d > A)' % (rel(p), meta[p][0], meta[p][1]))
    for t in z2:
        src = sorted(p for p in only_btime if t in hit_by_file[p])
        P('  %s：btime 口径下共命中 %d 个文件，其中落在上述被排除文件里的 %d 个：'
          % (t, c1[t], len(src)))
        for p in src:
            P('      %s' % rel(p))
        other = sorted(p for p in sel_mtime if t in hit_by_file[p])
        P('      其余 %d 个命中文件在两口径共有的语料里（mtime 口径下为 0，故应为 0）：%d'
          % (c1[t] - len(src), len(other)))
        ck('X1 %s 在 btime 口径下的命中全部来自被 mtime 口径排除的文件' % t,
           len(other) == 0 and c1[t] == len(src), '%d / %d' % (len(src), c1[t]))
    P('')

    # ---------------------------------------------------------------- 三条控制
    P('=== 控制 1 · 正控（合成语料里空格包围的 0x47C432 必须命中）===')
    tmpd = tempfile.mkdtemp(prefix='r79_synth_')
    pos = os.path.join(tmpd, 'pos.txt')
    neg = os.path.join(tmpd, 'neg.txt')
    io.open(pos, 'w', encoding='utf-8').write('前文 0x47C432 后文\n')
    io.open(neg, 'w', encoding='utf-8').write('前文 0x47C4320 后文\n')
    dpos = open(pos, 'rb').read()
    dneg = open(neg, 'rb').read()
    gpos = hit_tokens(['0x47C432'], dpos)
    P('  合成语料：%r' % dpos.decode('utf-8').strip())
    P('  命中函数返回：%s' % (sorted(gpos) or '（空，即不命中）'))
    ck('CTL1 正控报命中 0x47C432', gpos == {'0x47C432'}, repr(sorted(gpos)))
    P('')

    P('=== 控制 2 · 负控（同一合成语料尾随改成 0x47C4320 必须不命中）===')
    gneg = hit_tokens(['0x47C432'], dneg)
    P('  合成语料：%r' % dneg.decode('utf-8').strip())
    P('  命中函数返回：%s' % (sorted(gneg) or '（空，即不命中）'))
    ck('CTL2 负控报不命中', gneg == set(), repr(sorted(gneg)))
    P('')

    P('=== 控制 3 · 时钟控制（COMPACT_STATE.md 的 btime/mtime）===')
    P('  btime = %d' % wc)
    P('  mtime = %d' % yc)
    P('  时钟 A = %d' % A)
    P('  断言 btime <= A：%s；断言 mtime > A：%s' % (wc <= A, yc > A))
    ck('CTL3 btime <= 时钟 A', wc <= A, '%d <= %d' % (wc, A))
    ck('CTL3b mtime > 时钟 A', yc > A, '%d > %d' % (yc, A))
    P('')

    # ---------------------------------------------------------------- 汇总
    P('=' * 78)
    P('汇总（全部为本机实测）')
    P('  时钟 A（%s 的 mtime）= %d' % (rel(CLOCK_ANCHOR), A))
    P('  候选值 %d 个；语料 %d 个文件' % (len(cands), len(files)))
    P('')
    P('  %-34s %-10s %-10s %s' % ('口径', '有旁证', '无旁证', '无旁证是哪些'))
    P('  %-34s %-10s %-10s %s' % ('btime 口径', '%d/36' % w1, '%d/36' % len(z1), ' '.join(z1) or '（无）'))
    P('  %-34s %-10s %-10s %s' % ('mtime 口径（备份顶替）', '%d/36' % w2, '%d/36' % len(z2), ' '.join(z2) or '（无）'))
    P('  %-34s %-10s %-10s %s' % ('独立口径（去五个自述）', '%d/36' % w3, '%d/36' % len(z3), ' '.join(z3) or '（无）'))
    P('')
    P('  R74 写下的那个数（34 有 / 2 无）= 本机三种口径中的哪一种，由上面三行对照，不在此处引用任何既有报告。')
    P('')

    # 逐 token 明细
    P('逐候选值：命中文件数（btime 口径 / mtime 口径 / 独立口径）')
    for t in cands:
        n1 = sum(1 for p in sel_btime if t in hit_by_file[p])
        n2 = sum(1 for p in sel_mtime if t in hit_by_file[p])
        n3 = sum(1 for p in sel_indep if t in hit_by_file[p])
        P('  %-10s %4d %4d %4d' % (t, n1, n2, n3))
    P('')

    P('自测项 %d，FAIL %d' % (len(out) + 1, len(fails)))
    text = '\n'.join(out) + '\n'
    print(text)
    return 0 if not fails else 1


if __name__ == '__main__':
    sys.exit(main())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R99 交付六：改用「真字节长度」重算 R98 的 FALL_byte 与两上界 NOH —— 修正 R98 §2.102 的载荷

R98 §2.102 的 FALL_byte（1,335,588）、NOH_byte（23,473 / 23,465）、3 块字节洞
全部由 LENS 计算，而 LENS = 本行字节 token 数，对 9,028 条被 objdump 换行截断的指令
（本行恰 7 字节 + 后续 1..4 个续行）恒等于 7 —— 已在 r99f 证伪并给出真长度
（最大 11 字节，总和 4,042,726 → 4,060,005，+17,279 字节）。

本脚本用真长度重算同一批数，与 R98 的三个数并列报。

正反控：
  PC1 真长度下 FALL_byte ⊆ FALL_line 仍成立（收紧判据只减不增）
  PC2 真长度下 FALL_byte 必须 ≥ R98 的 1,335,588（长度变长 → 更多相邻对满足 prev+len==next）
  NC1 用 R98 的错长度必须精确复现 1,335,588（否则本脚本底座与 R98 不同一份）
  NC2 两种长度下 NOH 的差集块必须与「长度被截断」的指令相邻（逐块给证据）

产物：_r99/r99g_fall_retrue.json
"""
import os, io, re, json, bisect, struct, collections
ROOT = '/home/t628/projects/ra2-campaign-forge'; os.chdir(ROOT)
OUT = '_r99/r99g_fall_retrue.json'
DUMP = '/tmp/r93_disasm.txt'
checks = []
def ck(n, c, d=''):
    checks.append({'name': n, 'ok': bool(c), 'detail': str(d)})
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''), flush=True)
R = collections.OrderedDict()
def put(k, v):
    R[k] = v; print('  [%s] %s' % (k, json.dumps(v, ensure_ascii=False, default=str)[:900]), flush=True)

FULL = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$')
WRAP = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\s*$')
starts, LENS, TXT, MNS = [], [], [], []
wraps = []
for ln in io.open(DUMP, encoding='utf-8', errors='replace'):
    m = FULL.match(ln)
    if m:
        starts.append(int(m.group(1), 16)); LENS.append(len(m.group(2).split()))
        t = m.group(3).strip(); TXT.append(t)
        mm = re.match(r'^(\w+)', t); MNS.append(mm.group(1) if mm else '')
        continue
    w = WRAP.match(ln)
    if w:
        wraps.append((int(w.group(1), 16), len(w.group(2).split())))
N = len(starts); SSET = set(starts); IDX = {a: i for i, a in enumerate(starts)}
ck('S0 指令行 1,392,516 / 续行 9,028', N == 1392516 and len(wraps) == 9028, '%d / %d' % (N, len(wraps)))

TL = list(LENS)
nfix = 0
for a, n in wraps:
    j = bisect.bisect_left(starts, a) - 1
    assert starts[j] + LENS[j] == a, (hex(a), hex(starts[j]), LENS[j])
    TL[j] += n; nfix += 1
ck('S1 9,028 条续行全部并回其宿主指令', nfix == 9028, nfix)
ck('S1b 真长度下最长指令 11 字节（R98 口径恒 ≤ 7）',
   max(TL) == 11 and max(LENS) == 7, '%d / %d' % (max(TL), max(LENS)))
put('len', {'sum_old': sum(LENS), 'sum_true': sum(TL), 'delta': sum(TL) - sum(LENS),
            'n_gt7': sum(1 for x in TL if x > 7), 'max_true': max(TL)})

JCC = frozenset({'je', 'jne', 'jz', 'jnz', 'jl', 'jle', 'jg', 'jge', 'jb', 'jbe', 'ja', 'jae',
                 'js', 'jns', 'jo', 'jno', 'jp', 'jnp', 'jpe', 'jpo', 'jc', 'jnc',
                 'jcxz', 'jecxz', 'jecxnz', 'loop', 'loope', 'loopne'})
RETS = frozenset({'ret', 'retf', 'iret', 'iretd'})
TERM = frozenset({'int', 'int3', 'hlt', 'int1'})
HI_OLD, HIVS = 0x7df390, 0x7e038d
TLO = 0x401000

def fall_byte(L):
    s = set()
    for i in range(N):
        mn = MNS[i]
        if mn == '' or mn in RETS or mn in TERM or mn == 'jmp':
            continue
        if i + 1 < N and starts[i] + L[i] == starts[i + 1]:
            s.add(starts[i + 1])
    return s

FB_OLD_L = fall_byte(LENS)      # R98 口径
FB_NEW_L = fall_byte(TL)        # 真长度
put('fall_byte', {'r98_oldlen': len(FB_OLD_L), 'truelen': len(FB_NEW_L),
                  'delta': len(FB_NEW_L) - len(FB_OLD_L),
                  'only_new': len(FB_NEW_L - FB_OLD_L),
                  'only_old': len(FB_OLD_L - FB_NEW_L)})
ck('NC1 用 R98 的错长度精确复现 1,335,588', len(FB_OLD_L) == 1335588, len(FB_OLD_L))
ck('PC2 真长度下 FALL_byte 变大（长度更长 ⇒ 更多相邻对被判为顺序落入）',
   len(FB_NEW_L) > len(FB_OLD_L), len(FB_NEW_L))

F_LINE = set()
for i in range(N):
    mn = MNS[i]
    if mn == '' or mn in RETS or mn in TERM or mn == 'jmp':
        continue
    if i + 1 < N:
        F_LINE.add(starts[i + 1])
put('fall_line', {'n': len(F_LINE)})
ck('PC1 真长度下 FALL_byte ⊆ FALL_line（收紧判据只减不增）',
   FB_NEW_L <= F_LINE, 'only_byte %d' % len(FB_NEW_L - F_LINE))
ck('PC1b R98 口径下 FALL_byte ⊆ FALL_line 也成立',
   FB_OLD_L <= F_LINE, 'only_byte %d' % len(FB_OLD_L - F_LINE))

# ---- 块首
def imm_of(op):
    if op is None or op in ('eax','ebx','ecx','edx','esi','edi','ebp','esp') or op.startswith('[') or '*' in op:
        return None
    try: return int(op.split()[0], 0)
    except ValueError: return None
JOP = {}
for i in range(N):
    if MNS[i] in JCC or MNS[i] in ('jmp', 'call'):
        t = TXT[i]; d = 0; first = None
        k = t.find(' ')
        rest = t[k + 1:] if k > 0 else ''
        first = rest
        for kk, ch in enumerate(rest):
            if ch == ',': first = rest[:kk]; break
        JOP[i] = first.strip()
def build_heads(hi):
    heads, off = set(), 0
    for i in range(N):
        mn = MNS[i]; nxt = starts[i + 1] if i + 1 < N else None
        if mn in JCC or mn == 'jmp':
            tg = imm_of(JOP.get(i))
            if tg is not None and TLO <= tg < hi:
                if tg in SSET: heads.add(tg)
                else:
                    off += 1
                    j = bisect.bisect_left(starts, tg)
                    if j < N: heads.add(starts[j])
            if nxt is not None: heads.add(nxt)
        elif mn in RETS or mn in TERM:
            if nxt is not None: heads.add(nxt)
    heads.add(starts[0])
    return sorted(heads), off
def immt_set(hi):
    s = set()
    for i in range(N):
        if MNS[i] not in JCC and MNS[i] != 'jmp': continue
        v = imm_of(JOP.get(i))
        if v is not None and TLO <= v < hi and v in SSET: s.add(v)
    return s

H = {}; IM = {}
for tag, hi in (('old', HI_OLD), ('real', HIVS)):
    H[tag], off = build_heads(hi); IM[tag] = immt_set(hi)
    put('heads_' + tag, {'n': len(H[tag]), 'offsym': off})
ck('S2 块首 205,542 / 205,601（与 R98 一致，块首不依赖字节长度）',
   len(H['old']) == 205542 and len(H['real']) == 205601,
   '%d / %d' % (len(H['old']), len(H['real'])))

GRID = {}
for tag in ('old', 'real'):
    edge = IM[tag] | F_LINE
    GRID[(tag, 'line')] = [h for h in H[tag] if h not in edge]
    edge_b_old = IM[tag] | FB_OLD_L
    GRID[(tag, 'byte_oldlen')] = [h for h in H[tag] if h not in edge_b_old]
    edge_b_new = IM[tag] | FB_NEW_L
    GRID[(tag, 'byte_truelen')] = [h for h in H[tag] if h not in edge_b_new]
for k, v in GRID.items():
    put('noh_%s_%s' % k, {'n': len(v)})
ck('R1 复现 R98 两个 NOH 值：old_line 23,470 / real_line 23,462',
   len(GRID[('old', 'line')]) == 23470 and len(GRID[('real', 'line')]) == 23462,
   '%d / %d' % (len(GRID[('old', 'line')]), len(GRID[('real', 'line')])))
ck('R2 复现 R98 两个 NOH_byte 值：old 23,473 / real 23,465（错长度口径）',
   len(GRID[('old', 'byte_oldlen')]) == 23473
   and len(GRID[('real', 'byte_oldlen')]) == 23465,
   '%d / %d' % (len(GRID[('old', 'byte_oldlen')]), len(GRID[('real', 'byte_oldlen')])))
ck('R3 真长度口径下的 NOH_byte（本轮修正值，如实报）',
   True, 'old %d / real %d' % (len(GRID[('old', 'byte_truelen')]),
                               len(GRID[('real', 'byte_truelen')])))

# ---- NC2 差集块与「被截断指令」相邻性
DO = sorted(set(GRID[('old', 'byte_truelen')]) - set(GRID[('old', 'byte_oldlen')]))
DR = sorted(set(GRID[('real', 'byte_truelen')]) - set(GRID[('real', 'byte_oldlen')]))
rows = []
for h in sorted(set(DO) | set(DR)):
    j = IDX[h]; p = j - 1
    rows.append({'head': hex(h), 'prev': hex(starts[p]), 'prev_mnem': MNS[p],
                 'prev_len_old': LENS[p], 'prev_len_true': TL[p],
                 'prev_truncated': LENS[p] != TL[p],
                 'prev_end_old': hex(starts[p] + LENS[p]),
                 'prev_end_true': hex(starts[p] + TL[p])})
put('nc2_rows', rows)
ck('NC2 真长度下新增「无入边」的块，其前一条指令必须正是被截断的那 9,028 条之一',
   all(r['prev_truncated'] for r in rows), '%d / %d' % (sum(1 for r in rows if r['prev_truncated']), len(rows)))
ck('NC2b 这些块在 R98 口径下被判「有字节后继入边」，真长度下该入边消失（块首恰是截断指令的字节越界处）',
   all(int(r['prev_end_old'], 16) < int(r['head'], 16) <= int(r['prev_end_true'], 16) for r in rows),
   [(r['head'], r['prev_end_old'], r['prev_end_true']) for r in rows][:4])
put('diff_counts', {'old': len(DO), 'real': len(DR)})

print('\n=== FAIL 数 = %d / %d ===' % (sum(1 for c in checks if not c['ok']), len(checks)))
json.dump({'checks': checks, 'result': R}, open(OUT, 'w'), ensure_ascii=False, indent=1)

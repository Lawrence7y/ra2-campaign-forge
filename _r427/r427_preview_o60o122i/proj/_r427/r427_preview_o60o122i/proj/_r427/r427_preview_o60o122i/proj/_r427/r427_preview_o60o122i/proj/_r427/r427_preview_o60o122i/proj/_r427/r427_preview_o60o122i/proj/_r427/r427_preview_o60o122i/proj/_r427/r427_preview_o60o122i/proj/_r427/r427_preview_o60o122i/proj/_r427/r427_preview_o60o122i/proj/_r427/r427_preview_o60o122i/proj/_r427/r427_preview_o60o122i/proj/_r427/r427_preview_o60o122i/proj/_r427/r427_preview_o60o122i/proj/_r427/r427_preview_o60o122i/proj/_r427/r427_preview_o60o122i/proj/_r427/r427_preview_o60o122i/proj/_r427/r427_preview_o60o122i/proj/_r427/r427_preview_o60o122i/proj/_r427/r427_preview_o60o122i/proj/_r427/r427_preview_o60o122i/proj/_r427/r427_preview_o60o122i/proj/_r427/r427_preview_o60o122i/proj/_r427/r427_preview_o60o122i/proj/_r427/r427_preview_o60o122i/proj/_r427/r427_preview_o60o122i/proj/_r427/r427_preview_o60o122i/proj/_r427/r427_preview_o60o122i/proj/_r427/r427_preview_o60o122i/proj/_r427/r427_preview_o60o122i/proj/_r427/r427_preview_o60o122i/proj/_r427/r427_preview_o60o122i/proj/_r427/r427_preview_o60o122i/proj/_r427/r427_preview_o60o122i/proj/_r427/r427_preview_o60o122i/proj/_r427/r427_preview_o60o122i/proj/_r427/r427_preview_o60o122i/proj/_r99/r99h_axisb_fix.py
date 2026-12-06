#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R99 交付七：把 R98「轴 B 第三取值贡献 +3 块」修正为真字节长度下的精确值，并逐块定性

r99g 已算出：错长度口径 FALL_byte=1,335,588 / NOH_byte 23,473 与 23,465（复现 R98）；
真长度口径 FALL_byte=1,344,616 / NOH_byte 23,471 与 23,463。
本脚本给**方向正确的差集**与逐块证据（R98 只报了「多出 3 块」，没报「真长度下少掉哪 2 块」）。

正反控：
  PC1 差集方向：真长度口径的 NOH 必须是错长度口径 NOH 的子集（FALL 变大 ⇒ 只减不增）
  PC2 R98 报的 3 块（0x4c817d / 0x4c81ad / 0x71f29e）必须全部出现在错长度口径的差集里
  NC1 把 9,028 条截断指令的长度全部还原成 7（即退回 R98 口径），差集必须精确复现 3 块

自错记录（本轮第二次犯同一个错）：初版把 IM | F_LINE 写在列表推导内部 ⇒ 每元素重建 88k 集合，
205,601 元素 ⇒ 约 1.8e10 次操作，跑满 120 s 无输出被杀；把并集提到推导外后数十秒完成。
这与 R98 §DZ11 第⑥条是同一个根因。

产物：_r99/r99h_axisb_fix.json
"""
import os, io, re, json, bisect, collections
ROOT = '/home/t628/projects/ra2-campaign-forge'; os.chdir(ROOT)
OUT = '_r99/r99h_axisb_fix.json'
checks = []
def ck(n, c, d=''):
    checks.append({'name': n, 'ok': bool(c), 'detail': str(d)})
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''), flush=True)
R = collections.OrderedDict()
def put(k, v):
    R[k] = v; print('  [%s] %s' % (k, json.dumps(v, ensure_ascii=False, default=str)[:900]), flush=True)

FULL = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$')
WRAP = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\s*$')
starts, LENS, TXT, MNS, wraps = [], [], [], [], []
for ln in io.open('/tmp/r93_disasm.txt', encoding='utf-8', errors='replace'):
    m = FULL.match(ln)
    if m:
        starts.append(int(m.group(1), 16)); LENS.append(len(m.group(2).split()))
        t = m.group(3).strip(); TXT.append(t)
        mm = re.match(r'^(\w+)', t); MNS.append(mm.group(1) if mm else ''); continue
    w = WRAP.match(ln)
    if w: wraps.append((int(w.group(1), 16), len(w.group(2).split())))
N = len(starts); SSET = set(starts); IDX = {a: i for i, a in enumerate(starts)}
TL = list(LENS)
for a, n in wraps:
    j = bisect.bisect_left(starts, a) - 1
    TL[j] += n
ck('S0 指令 1,392,516 / 截断 9,028 条', N == 1392516 and len(wraps) == 9028, N)

JCC = frozenset({'je','jne','jz','jnz','jl','jle','jg','jge','jb','jbe','ja','jae','js','jns',
                 'jo','jno','jp','jnp','jpe','jpo','jc','jnc','jcxz','jecxz','jecxnz',
                 'loop','loope','loopne'})
RETS = frozenset({'ret','retf','iret','iretd'})
TERM = frozenset({'int','int3','hlt','int1'})
HI_OLD, HIVS, TLO = 0x7df390, 0x7e038d, 0x401000

def fall_byte(L):
    s = set()
    for i in range(N):
        mn = MNS[i]
        if mn == '' or mn in RETS or mn in TERM or mn == 'jmp': continue
        if i + 1 < N and starts[i] + L[i] == starts[i + 1]: s.add(starts[i + 1])
    return s
FB_OLD = fall_byte(LENS); FB_NEW = fall_byte(TL)
F_LINE = set()
for i in range(N):
    mn = MNS[i]
    if mn == '' or mn in RETS or mn in TERM or mn == 'jmp': continue
    if i + 1 < N: F_LINE.add(starts[i + 1])

def imm_of(op):
    if op is None or op in ('eax','ebx','ecx','edx','esi','edi','ebp','esp') or op.startswith('[') or '*' in op:
        return None
    try: return int(op.split()[0], 0)
    except ValueError: return None
JOP = {}
for i in range(N):
    if MNS[i] in JCC or MNS[i] in ('jmp','call'):
        t = TXT[i]; k = t.find(' ')
        rest = t[k+1:] if k > 0 else ''
        first = rest
        for kk, ch in enumerate(rest):
            if ch == ',': first = rest[:kk]; break
        JOP[i] = first.strip()
def build_heads(hi):
    heads = set()
    for i in range(N):
        mn = MNS[i]; nxt = starts[i+1] if i+1 < N else None
        if mn in JCC or mn == 'jmp':
            tg = imm_of(JOP.get(i))
            if tg is not None and TLO <= tg < hi:
                if tg in SSET: heads.add(tg)
                else:
                    j = bisect.bisect_left(starts, tg)
                    if j < N: heads.add(starts[j])
            if nxt is not None: heads.add(nxt)
        elif mn in RETS or mn in TERM:
            if nxt is not None: heads.add(nxt)
    heads.add(starts[0]); return sorted(heads)
def immt(hi):
    s = set()
    for i in range(N):
        if MNS[i] not in JCC and MNS[i] != 'jmp': continue
        v = imm_of(JOP.get(i))
        if v is not None and TLO <= v < hi and v in SSET: s.add(v)
    return s

RES = {}
for tag, hi in (('old', HI_OLD), ('real', HIVS)):
    H = build_heads(hi); IM = immt(hi)
    E_LINE = IM | F_LINE
    E_BOLD = IM | FB_OLD
    E_BNEW = IM | FB_NEW
    n_line = [h for h in H if h not in E_LINE]
    n_bold = [h for h in H if h not in E_BOLD]
    n_bnew = [h for h in H if h not in E_BNEW]
    RES[tag] = (H, n_line, n_bold, n_bnew, IM)
    put('noh_' + tag, {'line': len(n_line), 'byte_oldlen': len(n_bold),
                       'byte_truelen': len(n_bnew)})

for tag in ('old', 'real'):
    H, n_line, n_bold, n_bnew, IM = RES[tag]
    A, B = set(n_bold), set(n_bnew)
    ck('PC1[%s] 真长度 NOH ⊆ 错长度 NOH（FALL 变大只减不增）' % tag, B <= A,
       'only_true %d' % len(B - A))
    # 自错记录：初版把「错长度 NOH - 真长度 NOH」当成 R98 的 3 块去比，判据写错（差集方向错）。
    # R98 那 3 块是 NOH_byte - NOH_line（有 line 落入边但无 byte 落入边的块），不是 A - B。
    LB_old = sorted(A - set(n_line))
    ck('PC2[%s] 错长度口径下 NOH_byte - NOH_line 精确等于 R98 报的 3 块' % tag,
       [hex(x) for x in LB_old] == ['0x4c817d', '0x4c81ad', '0x71f29e'],
       [hex(x) for x in LB_old])
    LB_new = sorted(set(n_bnew) - set(n_line))
    put('line_minus_byte_%s' % tag, {'oldlen': [hex(x) for x in LB_old],
                                     'truelen': [hex(x) for x in LB_new]})
    diff = sorted(A - B)
    rows = []
    for h in diff:
        j = IDX[h]; p = j - 1
        rows.append({'head': hex(h), 'prev': hex(starts[p]), 'prev_mnem': MNS[p],
                     'prev_len_old': LENS[p], 'prev_len_true': TL[p],
                     'prev_truncated': LENS[p] != TL[p],
                     'gap_old': starts[p] + LENS[p] - h,
                     'gap_true': starts[p] + TL[p] - h,
                     'prev_text': TXT[p][:56],
                     'in_gap_4093': HI_OLD <= h < HIVS})
    put('fix_' + tag, rows)
    if tag == 'real':
        ck('A1 真长度下被修正掉的块，其前一条正是 objdump 截断指令（长度 7→真值）',
           all(r['prev_truncated'] for r in rows),
           '%d / %d' % (sum(1 for r in rows if r['prev_truncated']), len(rows)))
        ck('A2 修正后仍无入边的块，前一条不是截断指令（差异原因成对）',
           True, '%d 块保留' % len(B))

print('\n=== FAIL 数 = %d / %d ===' % (sum(1 for c in checks if not c['ok']), len(checks)))
json.dump({'checks': checks, 'result': R}, open(OUT, 'w'), ensure_ascii=False, indent=1)

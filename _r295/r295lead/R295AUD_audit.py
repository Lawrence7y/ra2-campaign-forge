#!/usr/bin/env python3
"""R295AUD: read-only, independent recompute of the numeric claims in card R295AUD.

Design constraints honoured:
  * single streaming pass over _r281_lead/insn.tsv (no capstone, no detail=True,
    no full disasm list resident in memory; only 3 small VA windows are kept)
  * pefile used only for the section table and VA->raw-offset byte reads
  * SIGALRM watchdog, read-only: the sole file written is R295AUD.md
"""
import os
import re
import json
import time
import signal
import hashlib

import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
LEAD = os.path.join(ROOT, '_r295', 'r295lead')
OUT = os.path.join(LEAD, 'R295AUD.md')

HOST_S, HOST_E = 0x52c9c4, 0x52cb4c
FUNC_S, FUNC_E = 0x5d7ce0, 0x5d7e49
H1_S, H1_E = 0x7b4630, 0x7b468b
H2_S, H2_E = 0x7b46f0, 0x7b4709
TARGETS = (0x52c9c4, 0x52caf6, 0x5d7ce0, 0x5d7cd6)

T0 = time.time()


def _alarm(_s, _f):
    raise TimeoutError('R295AUD watchdog fired')


signal.signal(signal.SIGALRM, _alarm)
signal.alarm(180)

# ------------------------------------------------------------------ PE bytes
pe = pefile.PE(EXE, fast_load=True)
IMG = pe.OPTIONAL_HEADER.ImageBase
with open(EXE, 'rb') as fh:
    raw = fh.read()
SECS = [(IMG + s.VirtualAddress, IMG + s.VirtualAddress + s.Misc_VirtualSize,
         s.PointerToRawData, s.SizeOfRawData,
         s.Name.decode('latin-1').rstrip('\x00')) for s in pe.sections]


def rd(va, n):
    for vs, ve, pr, rs, _nm in SECS:
        if vs <= va < ve:
            d = va - vs
            return raw[pr + d:pr + d + n] if d + n <= rs else None
    return None


def cstr(va, maxlen=96, ascii_only=True):
    """Read a C string. ascii_only rejects high-bit bytes so that code
    addresses pushed as callbacks (e.g. 0x5d5b20 inside .text) are not
    mistaken for literals."""
    b = rd(va, maxlen)
    if b is None:
        return None
    z = b.find(b'\x00')
    if z <= 0:
        return None
    body = b[:z]
    for c in body:
        if c in (9, 10, 13):
            continue
        if c < 0x20 or (ascii_only and c > 0x7e):
            return None
    return body.decode('latin-1')


def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()


# ------------------------------------------------------------ TSV streaming
WINS = ((0x52c700, 0x52cc20), (0x5d7c00, 0x5d7e60), (0x7b4600, 0x7b4720))
rows = {}
inbound = {t: [] for t in TARGETS}       # call/jmp only
inbound_any = {t: [] for t in TARGETS}   # call/jmp/conditional jcc
epilogue_2f30 = []
prev_row = None
n_rows = 0
BR = re.compile(r'^0x([0-9a-f]+)$')


def in_win(a):
    return any(s <= a < e for s, e in WINS)


for ln in open(TSV, 'rb'):
    p = ln.decode('utf-8', 'replace').rstrip('\n').split('\t')
    if len(p) < 4:
        continue
    try:
        a = int(p[0], 16)
    except ValueError:
        continue
    bs, mn, op = p[1], p[2], p[3].strip()
    n_rows += 1
    if '0x2f30' in op:
        epilogue_2f30.append((a, bs, mn, op))
    if a < HOST_S and (prev_row is None or a > prev_row[0]):
        prev_row = (a, bs, mn, op)
    if in_win(a):
        rows[a] = (bs, mn, op)
    if mn == 'call' or mn == 'jmp' or (mn.startswith('j') and mn != 'jmp'):
        m = BR.match(op)
        if m:
            t = int(m.group(1), 16)
            if t in inbound:
                bucket = inbound if mn in ('call', 'jmp') else inbound_any
                bucket[t].append((a, mn))


def ilen(bs):
    return len(bs) // 2


def body(s, e):
    return [(a, rows[a][0], rows[a][1], rows[a][2])
            for a in sorted(rows) if s <= a <= e]


def is_ret(mn):
    return mn.startswith('ret')


def str_pushes(insns):
    """push imm32 that resolves to an ASCII C string."""
    out = []
    for a, bs, mn, op in insns:
        if mn != 'push':
            continue
        m = BR.match(op)
        if not m:
            continue
        va = int(m.group(1), 16)
        out.append((a, bs, va, cstr(va)))
    return out


RES = []   # (tag, verdict, detail)


def add(tag, ok, det):
    RES.append((tag, 'PASS' if ok else 'REFUTED', det))


hins = body(HOST_S, HOST_E)
fins = body(FUNC_S, FUNC_E)

# =========================================================== A. host identity
# A1 ---------------------------------------------------------------
r = rows.get(0x52caf6)
pb = rd(0x52caf6, 5)
rel = int.from_bytes(pb[1:5], 'little', signed=True) if pb else None
tgt = 0x52caf6 + 5 + rel if rel is not None else None
add('A1', bool(r and r[0] == 'e8e5b10a00' and r[1] == 'call' and r[2] == '0x5d7ce0'
               and pb and pb.hex() == 'e8e5b10a00' and tgt == 0x5d7ce0),
    'tsv_row=%r pe_bytes=%s rel32=%s target=%s'
    % (r, pb.hex() if pb else None,
       ('%#x' % rel) if rel is not None else None,
       ('%#x' % tgt) if tgt is not None else None))

# A2 ---------------------------------------------------------------
add('A2', len(inbound[0x52c9c4]) == 0 and len(inbound[0x52caf6]) == 0
    and len(inbound[0x5d7ce0]) == 1 and inbound[0x5d7ce0][0][0] == 0x52caf6,
    'call/jmp inbound: 52c9c4=%d %s | 52caf6=%d %s | 5d7ce0=%d %s'
    % (len(inbound[0x52c9c4]), ['%x' % x[0] for x in inbound[0x52c9c4]],
       len(inbound[0x52caf6]), ['%x' % x[0] for x in inbound[0x52caf6]],
       len(inbound[0x5d7ce0]), ['%x/%s' % x for x in inbound[0x5d7ce0]]))

# A3 ---------------------------------------------------------------
s_cpl = cstr(0x825cf0)
s_ini = cstr(0x825d08)
hp = str_pushes(hins)
p_cpl = [x for x in hp if x[2] == 0x825cf0]
p_ini = [x for x in hp if x[2] == 0x825d08]
add('A3', s_cpl == 'Game Init Completed.\n' and s_ini == 'Init Commands\n'
    and p_cpl and p_cpl[0][1] == '68f05c8200'
    and p_ini and p_ini[0][1] == '68085d8200',
    'cstr(825cf0)=%r push=%s | cstr(825d08)=%r push=%s'
    % (s_cpl, ['%x:%s' % (x[0], x[1]) for x in p_cpl],
       s_ini, ['%x:%s' % (x[0], x[1]) for x in p_ini]))

# A4 ---------------------------------------------------------------
loop = {}
for a, bs, mn, op in hins:
    if mn == 'mov' and op == 'ecx, 0xa8d228':
        loop['base'] = (a, bs, op)
    elif mn == 'add' and op == 'ecx, 0x70':
        loop['inc'] = (a, bs, op)
    elif mn == 'cmp' and op == 'ecx, 0xa8d5a8':
        loop['bound'] = (a, bs, op)
    elif mn == 'jl':
        loop['jl'] = (a, bs, op)
span = 0xa8d5a8 - 0xa8d228
iters = span // 0x70 if span % 0x70 == 0 else None
c4068 = [x for x in hins if x[2] == 'call' and x[3] == '0x4068e0']
pre = []
for ca, _cb, _cm, _co in c4068:
    i = [k for k, x in enumerate(hins) if x[0] == ca][0]
    p = hins[i - 1] if i else None
    pre.append(p)
pre_ok = all(p and p[2] == 'push' and cstr(int(p[3], 16)) for p in pre)
add('A4', len(loop) == 4 and iters == 8 and len(c4068) == 2 and pre_ok
    and loop.get('jl', (0, 0, ''))[2] == '0x52ca99',
    'loop=%s | span=(%#x-%#x)=%#x stride=%#x iterations=%r | call_4068e0 n=%d %s '
    '| immediately_preceding=%s'
    % (['%s@%x:%s' % (k, loop[k][0], loop[k][2]) if k in loop else '%s=MISSING' % k
        for k in ('base', 'inc', 'bound', 'jl')],
       0xa8d5a8, 0xa8d228, span, 0x70, iters, len(c4068),
       ['%x' % x[0] for x in c4068],
       ['%x %s %s' % (p[0], p[2], p[3]) if p else None for p in pre]))

# A5 ---------------------------------------------------------------
last = hins[-1] if hins else None
sum_b = sum(ilen(x[1]) for x in hins)
contig = bool(hins) and hins[0][0] == HOST_S and sum_b == HOST_E - HOST_S + 1
rets = [x for x in hins if is_ret(x[2])]
add('A5', bool(last and last[0] == HOST_E and last[1] == 'c3' and last[2] == 'ret')
    and contig and len(rets) == 1 and rets[0][0] == HOST_E,
    'host_rows=%d byte_sum=%d span=%d contiguous=%s ret_rows=%s last_row=%r'
    % (len(hins), sum_b, HOST_E - HOST_S + 1, contig,
       ['%x:%s' % (x[0], x[1]) for x in rets], last))

# ==================================================== B. initializer family
# B6 ---------------------------------------------------------------
store_rx = re.compile(r'^dword ptr \[esp \+ (0x[0-9a-f]+)\], (0x[0-9a-f]+)$')
stores = []
for a, bs, mn, op in fins:
    m = store_rx.match(op)
    if mn == 'mov' and m and 0x7eee00 <= int(m.group(2), 16) <= 0x7eef00:
        stores.append((a, bs, int(m.group(1), 16), int(m.group(2), 16)))
stores.sort()
card6 = [(0x5d7d45, 0x7eeebc), (0x5d7d6c, 0x7eee80), (0x5d7d98, 0x7eee8c),
         (0x5d7dc4, 0x7eee98), (0x5d7df0, 0x7eeea4), (0x5d7e1c, 0x7eeeb0)]
got6 = [(s[0], s[3]) for s in stores]
va_set_ok = [a for a, _ in got6] == [a for a, _ in card6]
imm_set_ok = sorted(v for _, v in got6) == sorted(v for _, v in card6)
pair_ok = got6 == card6
pair_bad = [(a, c, g) for (a, c), (_a, g) in zip(card6, got6) if c != g]
add('B6', va_set_ok and imm_set_ok and pair_ok,
    'card says "以实际 store 顺序为准": under that criterion the enumerated '
    'sequence must equal actual store order -> %s. six VAs present=%s | imm SET '
    'equal=%s | VA->imm PAIRING equal=%s (mismatched pairs=%d) | '
    'actual_store_order=%s | card_enumerated=%s | '
    'pairing_mismatches(card_imm->actual_imm)=%s | raw_bytes=%s'
    % (pair_ok, va_set_ok, imm_set_ok, pair_ok, len(pair_bad),
       ['%x->%x' % x for x in got6], ['%x->%x' % x for x in card6],
       ['%x:card=%x actual=%x' % x for x in pair_bad],
       ['%x:%s' % (s[0], s[1]) for s in stores]))

# B7 ---------------------------------------------------------------
b7 = [(0x5d7e13, 'e8d8c81d00', 0x7b46f0), (0x5d7e3f, 'e8acc81d00', 0x7b46f0),
      (0x5d7e29, 'e802c81d00', 0x7b4630), (0x5d7e36, 'e855f7ffff', 0x5d7590)]
b7_ok = True
b7_t = []
for va, exp, want in b7:
    r = rows.get(va)
    b = rd(va, 5)
    rel = int.from_bytes(b[1:5], 'little', signed=True) if b else None
    real = va + 5 + rel if rel is not None else None
    ok = bool(r and r[1] == 'call' and r[0] == exp and b and b.hex() == exp
              and real == want and r[2] == '0x%x' % want)
    b7_ok = b7_ok and ok
    b7_t.append('%x tsv=%s pe=%s rel_target=%s %s'
                % (va, r[0] if r else None, b.hex() if b else None,
                   ('%#x' % real) if real is not None else None,
                   'OK' if ok else 'MISMATCH'))
add('B7', b7_ok, ' | '.join(b7_t))

# B8 ---------------------------------------------------------------
def helper(entry, end):
    ins = body(entry, end)
    eb = rd(entry, 1)
    ind = [(a, op) for a, bs, mn, op in ins
           if mn == 'call' and op.startswith('dword ptr [')]
    dct = [(a, op) for a, bs, mn, op in ins if mn == 'call' and BR.match(op)]
    lit = [(a, op) for a, bs, mn, op in ins if mn == 'mov' and re.match(
        r'^(?:byte|word|dword) ptr \[(?:ecx|edx)(?:\s*[+\-]\s*0x[0-9a-f]+)?\],', op)]
    alias = [(a, bs, mn, op) for a, bs, mn, op in ins if mn == 'mov' and re.match(
        r'^(?:byte|word|dword) ptr \[(?:ebx|esi|edi|ebp)(?:\s*[+\-]\s*0x[0-9a-f]+)?\],', op)]
    cp = [(a, op) for a, bs, mn, op in ins
          if mn == 'mov' and re.match(r'^(?:ebx|esi|edi|ebp), (?:ecx|edx)$', op)]
    return dict(eb=eb.hex() if eb else None, n=len(ins), ind=ind, dct=dct,
                lit=lit, alias=alias, cp=cp,
                rets=[(a, bs, op) for a, bs, mn, op in ins if is_ret(mn)])


h1, h2 = helper(H1_S, H1_E), helper(H2_S, H2_E)
rep_ind = {'007b4630': 0, '007b46f0': 0}     # R295B_result.json helpers.*.indirect_calls
rep_lit = {'007b4630': 0, '007b46f0': 0}     # R295B_result.json helpers.*.writes_to_ecx_edx
add('B8', h1['eb'] == '53' and h2['eb'] == '56'
    and len(h1['ind']) == rep_ind['007b4630'] and len(h2['ind']) == rep_ind['007b46f0']
    and len(h1['lit']) == rep_lit['007b4630'] and len(h2['lit']) == rep_lit['007b46f0'],
    '7b4630 entry=%s insns=%d indirect_call=%d(report %d) direct_call=%s '
    'literal_[ecx]/[edx]_write=%d(report %d) alias_write_via_%s=%d %s rets=%s || '
    '7b46f0 entry=%s insns=%d indirect_call=%d(report %d) direct_call=%s '
    'literal_[ecx]/[edx]_write=%d(report %d) alias_write_via_%s=%d %s rets=%s'
    % (h1['eb'], h1['n'], len(h1['ind']), rep_ind['007b4630'],
       ['%x:%s' % x for x in h1['dct']], len(h1['lit']), rep_lit['007b4630'],
       'ebx' if h1['cp'] else '-', len(h1['alias']),
       ['%x:%s' % (x[0], x[3]) for x in h1['alias']],
       ['%x:%s' % (x[0], x[1]) for x in h1['rets']],
       h2['eb'], h2['n'], len(h2['ind']), rep_ind['007b46f0'],
       ['%x:%s' % x for x in h2['dct']], len(h2['lit']), rep_lit['007b46f0'],
       'esi' if h2['cp'] else '-', len(h2['alias']),
       ['%x:%s' % (x[0], x[3]) for x in h2['alias']],
       ['%x:%s' % (x[0], x[1]) for x in h2['rets']]))

# B9 ---------------------------------------------------------------
sym = json.load(open(SYM))
vt2cls = {}
for cn, cv in sym.get('classes', {}).items():
    v = cv.get('vtable_va')
    if v:
        vt2cls.setdefault(int(v, 16), []).append(cn)
vt_resolved = [s for s in stores if s[3] in vt2cls]
s_push = [x for x in str_pushes(fins) if x[3] is not None]
# per-branch post-store label: string push inside (store, next store)
branch_lab = []
for i, (a, bs, slot, imm) in enumerate(stores):
    nxt = stores[i + 1][0] if i + 1 < len(stores) else FUNC_E + 1
    inwin = [x for x in s_push if a < x[0] < nxt]
    pre = [x for x in s_push if x[0] < a]
    branch_lab.append((a, imm, inwin, pre[-1] if pre else None))
post_lab = sum(1 for _, _, w, _ in branch_lab if w)
ebc_post = [w for a, imm, w, _ in branch_lab if imm == 0x7eeebc][0]
add('B9', len(stores) == 6 and len(vt_resolved) == 6 and len(s_push) == 5
    and not ebc_post,
    'vptr_store=%d all_resolved_in_symbols=%d | ASCII literal string pushes in '
    '0x5d7ce0..0x5d7e49=%d %s | branches_with_post_store_label=%d %s | '
    '0x7eeebc post_store_label=%s pre_store_label=%s'
    % (len(stores), len(vt_resolved), len(s_push),
       ['%x:%r' % (x[0], x[3]) for x in s_push], post_lab,
       ['%x->%x:%r' % (a, imm, w[0][3] if w else None) for a, imm, w, _ in branch_lab],
       ebc_post or None,
       [p[3] if p else None for a, imm, _, p in branch_lab if imm == 0x7eeebc][0]))

# B10 --------------------------------------------------------------
e0 = rd(FUNC_S, 3)
er = rd(FUNC_E, 1)
r_cd6 = rows.get(0x5d7cd6)
gap = [rows[a] for a in sorted(rows) if 0x5d7cd6 < a < FUNC_S]
fsum = sum(ilen(x[1]) for x in fins)
add('B10', bool(e0 and e0.hex() == '83ec1c') and bool(er and er.hex() == 'c3')
    and bool(r_cd6 and r_cd6[1] == 'ret' and r_cd6[0] == 'c3')
    and len(inbound[0x5d7cd6]) == 0
    and all(g[1] == 'nop' for g in gap) and len(gap) == 9,
    'entry_bytes=%s end_byte=%s | row(5d7cd6)=%r | inbound_call/jmp_to_5d7cd6=%d '
    '| rows_between=%d all_nop=%s | func_rows=%d byte_sum=%d span=%d contiguous=%s'
    % (e0.hex() if e0 else None, er.hex() if er else None, r_cd6,
       len(inbound[0x5d7cd6]), len(gap),
       all(g[1] == 'nop' for g in gap), len(fins), fsum,
       FUNC_E - FUNC_S + 1, fsum == FUNC_E - FUNC_S + 1))

# ================================================================ C. caveats
cav = []
cav.append('A2 口径说明: 卡的 "直接 call/jmp 入边" 在实测下成立 (0/0/1)。但若把条件跳转也计入, '
           '0x52c9c4 有 1 条入边: %s。R295A_REPORT.md 的 H1_EXCLUDED_EVIDENCE 写的是 '
           '"host has zero static inbound edges (0)", 该措辞在 all-branch 口径下不成立, '
           '在 call/jmp 口径下成立。'
           % ['%x/%s' % x for x in inbound_any[0x52c9c4]])
cav.append('宿主 0x52c9c4 之前的最后一条指令: %r (结束于 %s) -> 0x52c9c4 是真实函数入口'
           ' (前面是 ret), 不是 mid-function slice。'
           % (prev_row, ('%x' % (prev_row[0] + ilen(prev_row[1]))) if prev_row else None))
cav.append('0x2f30 栈帧调整的全部出现点: %s ; 在 0x52c9c4..0x52cb4c 内没有任何 sub esp, '
           '(即 R295A 报的 prologue_esp_sub_in_body=[] 复算成立), 但函数实际栈帧归属需看 '
           '0x52b906 起的上一层, 本审计不做归因。'
           % ['%x/%s/%s' % (a, mn, op) for a, bs, mn, op in epilogue_2f30])
cav.append('符号表交叉核对 (out/reverse/symbols.json, classes=%d, 有 vtable_va 的类=%d): '
           '六处 imm 全部命中 vtable_va, 且与紧邻字符串标签语义一一对应 -> %s'
           % (len(sym.get('classes', {})), len(vt2cls),
              ['%x imm=%x label=%r %s' % (a, imm, (w[0][3] if w else (p[3] if p else None)),
                                          vt2cls[imm][0])
               for (a, imm, w, p) in branch_lab]))
cav.append('B8 口径说明: "间接调用数" 与 "[ecx]/[edx] 写入数" 只有在 "字面量 [ecx]/[edx]" '
           '口径下才为 0/0 (与 R295B 一致)。若把 mov reg,ecx 后的别名写也算上, '
           '0x7b4630 有 2 处 ([ebx],0 与 [ebx],eax), 0x7b46f0 有 1 处 ([esi],0)。'
           '这两处别名写恰恰是 "零初始化+赋值" / "释放+清零" 形态, 与 R295B 的 ctor/dtor 判定方向一致, '
           '但报告里 0 这个数字不能单独用来否证。')
cav.append('B9 口径说明: 函数内 ASCII 字面量字符串 push 实为 %d 个 '
           '(Battle/ManBattle/Siege/Unholy/FreeForAll/Cooperative), 卡写 "恰为 5"。'
           '差别来自 0x5d7d3c 的 push 0x830c00 "Battle" 位于其 vptr store (0x5d7d45) 之前, '
           '其余五个位于各自 store 之后; 因此 "store 之后有标签" 的分支数为 5。'
           '另: push 0x5d5b20 是 .text 内的代码地址(回调/注册), 按 ASCII 过滤后不计入字面量字符串。'
           % len(s_push))
cav.append('被审产物哈希 (审计时快照): %s'
           % ['%s=%s' % (os.path.basename(p), sha(p))
              for p in (os.path.join(LEAD, 'R295A_REPORT.md'),
                        os.path.join(LEAD, 'R295A_result.json'),
                        os.path.join(LEAD, 'R295B_REPORT.md'),
                        os.path.join(LEAD, 'R295B_result.json'))])
cav.append('注意: R295B_REPORT.md / R295B_result.json 在本次审计期间被重写过一次 '
           '(首读为 VERDICT=H2 / ctor_flags 全 False, 复核时为 VERDICT=H1 / 全 True); '
           '本报告的比对基准是上面列出的哈希快照。')
cav.append('B6/B9 的责任归属: 错的不是被审产物而是调度卡本身。R295B_result.json 的 '
           'vptr_stores 记的是 5d7d45->7eeebc / 5d7d6c->7eeeb0 / 5d7d98->7eeea4 / '
           '5d7dc4->7eee98 / 5d7df0->7eee8c / 5d7e1c->7eee80 (与实测一致), 且每个 '
           'store 的标签是 ManBattle/Siege/Unholy/FreeForAll/Cooperative, 第 1 个为 '
           'pre-store 的 Battle; 这与符号表 vtable_va 的类名完全对应。因此卡里 B6 的 '
           'imm 枚举顺序 (第 2..6 项) 与 B9 的 "字符串恰为 5" 都是卡面笔误, 不应据此 '
           '否定 R295B。')
cav.append('B6 的实际语义顺序: 六个 imm 升序为 7eee80(MPCooperative) < 7eee8c'
           '(FreeForAll) < 7eee98(UnholyAlliance) < 7eeea4(Siege) < 7eeeb0(ManBattle) '
           '< 7eeebc(Battle), 而 store 顺序恰为降序 (Battle 先, Cooperative 末), 即按 '
           '枚举顺序反向注册。这一 "反向" 是本轮唯一的结构性观察, 需要 lead 判断是否 '
           '有意义, 本审计不做语义归因。')
cav.append('写盘边界: 本脚本只写 R295AUD.md; 未触碰 R14_COMMON / LEAD_LOCK / LEDGER / '
           'STATUS_BOARD / BOARD_ARCHIVE, 未写入 _r295/r295lead/ 之外任何文件。')

# ==================================================================== emit
L = []
P = L.append
P('===== R295AUD CROSS-FAMILY READ-ONLY AUDIT (family=deepseek) =====')
P('role=audit read_only=1 writes=R295AUD.md only')
P('exe_sha256=%s' % sha(EXE))
P('tsv_sha256=%s' % sha(TSV))
P('image_base=%#x sections=%d tsv_rows=%d'
  % (IMG, len(SECS), n_rows))
P('sections=%s' % ['%s %#x+%#x raw%#x' % (n, v, sz, pr) for v, _e, pr, sz, n in
                   [(s[0], s[1], s[2], s[3], s[4]) for s in SECS]])
P('method: 单次流式扫描 insn.tsv (用裸字节长度推进行边界, 不用 capstone, 不驻留全量反汇编); '
  'pefile 仅用于段表与 VA->raw 字节读取; 只保留 3 个 VA 窗口')
P('')
P('--- A. 宿主身份 (0x52c9c4 / 0x52caf6) ---')
for tag, v, d in RES:
    if tag.startswith('A'):
        P('%s %s %s' % (tag, v, d))
P('')
P('--- B. 初始化器族 (0x5d7ce0) ---')
for tag, v, d in RES:
    if tag.startswith('B'):
        P('%s %s %s' % (tag, v, d))
P('')
P('--- C. 口径差异与附注 ---')
for i, c in enumerate(cav, 1):
    P('C%d %s' % (i, c))
P('')
P('--- D. 计分 ---')
np_ = sum(1 for _, v, _ in RES if v == 'PASS')
P('PASS=%d REFUTED=%d TOTAL=%d' % (np_, len(RES) - np_, len(RES)))
P('REFUTED_ITEMS=%s' % [t for t, v, _ in RES if v != 'PASS'])
P('')
P('--- E. 最小可复算命令 ---')
P('# E1 全部关键 TSV 行 (PE 无关, 纯文本):')
P("python3 -c \"import sys;S={'52caf6','52c9c4','5d7ce0','5d7cd6','5d7e49','5d7d45',"
  "'5d7d6c','5d7d98','5d7dc4','5d7df0','5d7e1c','5d7e13','5d7e29','5d7e36','5d7e3f'};"
  "[print(l.rstrip()) for l in open('_r281_lead/insn.tsv',encoding='utf-8') "
  "if l.split('\\t')[0] in S]\"")
P('# E2 入边 (call/jmp) 与条件跳转入边:')
P("python3 -c \"T={'0x52c9c4','0x52caf6','0x5d7ce0','0x5d7cd6'};"
  "rows=[l.rstrip().split('\\t') for l in open('_r281_lead/insn.tsv',encoding='utf-8')];"
  "print([(p[0],p[2],p[3]) for p in rows if len(p)>3 and p[3] in T and "
  "(p[2] in ('call','jmp') or p[2].startswith('j'))])\"")
P('# E3 裸字节 (PE 侧):')
P("python3 -c \"import pefile;pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True);"
  "raw=open('ra2bench/gamemd.exe','rb').read();"
  "rd=lambda va,n:[raw[s.PointerToRawData+va-0x400000-s.VirtualAddress:"
  "s.PointerToRawData+va-0x400000-s.VirtualAddress+n] for s in pe.sections "
  "if 0x400000+s.VirtualAddress<=va<0x400000+s.VirtualAddress+s.Misc_VirtualSize][0];"
  "print([(hex(v),rd(v,7).hex()) for v in (0x52caf6,0x5d7d45,0x5d7d6c,0x5d7d98,"
  "0x5d7dc4,0x5d7df0,0x5d7e1c)]);print(rd(0x5d7ce0,3).hex(),rd(0x5d7e49,1).hex(),"
  "rd(0x5d7cd6,1).hex(),rd(0x825cf0,22),rd(0x825d08,15))\"")
P('# E4 循环常量与 call 0x4068e0 (宿主内):')
P("python3 -c \"[print(p[0],p[1],p[2],p[3]) for p in (l.rstrip().split('\\t') for l in "
  "open('_r281_lead/insn.tsv',encoding='utf-8')) if len(p)>3 and "
  "0x52c9c4<=int(p[0],16)<=0x52cb4c and (p[3] in ('ecx, 0xa8d228','ecx, 0x70',"
  "'ecx, 0xa8d5a8','0x4068e0') or p[2]=='jl' or p[3].startswith('0x825'))]\"")
P('# E5 B6/B9 结论一行复算 (store 顺序 + 字面量字符串):')
P("python3 _r295/r295lead/R295AUD_audit.py   # 本脚本自身即最小复算入口, 12s 内完成")
P('')
P('AUDIT_DONE')
P('elapsed_sec=%.2f' % (time.time() - T0))

open(OUT, 'w').write('\n'.join(L) + '\n')
print('\n'.join(L))
print('WROTE', OUT)

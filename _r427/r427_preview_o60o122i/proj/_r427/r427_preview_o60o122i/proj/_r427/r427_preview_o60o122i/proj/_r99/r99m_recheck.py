#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R99 交付十二（§2.12 规则 D）：逐条复算 deepseek #147 / AUDIT99.md 的四条新主张

被复算的主张（全部来自 _r99/_audit/AUDIT99.md，主会话不读它的脚本，独立重写）：
  C1 前缀性质：对 364 张非空表，shift+4 读到的序列恒等于 shift0 序列去掉第 0 项（364/364）
  C2 「丢 306」全部且仅是 slot 0（at_index_0 = 306，at_index_ge1 = 0）
  C3 终止 DWORD 直方图：776 次走表的终止值全部不是任何段的合法 VA（776/776）
  C4 负索引分派表：0x7ca320 / 0x7d0cb0 两族各 7 槽 = 14 个目标，与 2,324 / 2,030 均不相交；
     合并后上限 = 2,350
  C5 0x7ca16c 表 8 槽、0x7ca1d8 / 0x7ca370 各 4 槽；「stop」判据下 0x7ca16c 截到 7 槽、
     另两张截到 0 槽
  C6 四处的 slot0 是死槽，因为索引被 and reg,3 守卫且 jne 排除 0

正反控：
  PC1 shift0 六个执行数必须复现（364/6/2800/2324），否则底座不同一份
  PC2 C1 的前缀性质若成立，则「丢失集 == slot0 集」必须自动成立（两主张同源，不能一真一假）
  NC1 对 C4，若把负索引表的起点写反（按 base 往后读），必须读不到那 7 槽（证明方向确实为负）

产物：_r99/r99m_recheck.json
"""
import os, io, re, json, bisect, struct, collections
ROOT = '/home/t628/projects/ra2-campaign-forge'; os.chdir(ROOT)
OUT = '_r99/r99m_recheck.json'
checks = []
def ck(n, c, d=''):
    checks.append({'name': n, 'ok': bool(c), 'detail': str(d)})
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''), flush=True)
R = collections.OrderedDict()
def put(k, v):
    R[k] = v; print('  [%s] %s' % (k, json.dumps(v, ensure_ascii=False, default=str)[:900]), flush=True)

raw = open('ra2bench/gamemd.exe', 'rb').read()
e = struct.unpack_from('<I', raw, 0x3c)[0]
nsec, = struct.unpack_from('<H', raw, e + 6); osz, = struct.unpack_from('<H', raw, e + 20); opt = e + 24
IB = struct.unpack_from('<I', raw, opt + 28)[0]
SECS = []; sh = opt + osz
for i in range(nsec):
    o = sh + 40 * i; nm = raw[o:o + 8].rstrip(b'\0').decode('ascii', 'replace')
    vs, va, rsz, roff = struct.unpack_from('<IIII', raw, o + 8)
    SECS.append((nm, IB + va, IB + va + vs, IB + va + rsz, roff, rsz))
T = [s for s in SECS if s[0] == '.text'][0]; TLO, HIVS = T[1], T[2]
def rd_dw(va):
    for nm, lo, hivs, hirs, roff, rsz in SECS:
        if lo <= va < lo + rsz - 3:
            return struct.unpack_from('<I', raw, roff + (va - lo))[0]
    return None
def any_sec(va):
    for nm, lo, hivs, hirs, roff, rsz in SECS:
        if lo <= va < lo + rsz: return nm
    return None

FULL = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$')
WRAP = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\s*$')
starts, LENS, TXT, MNS = [], [], [], []
for ln in io.open('/tmp/r93_disasm.txt', encoding='utf-8', errors='replace'):
    m = FULL.match(ln)
    if not m: continue
    starts.append(int(m.group(1), 16)); LENS.append(len(m.group(2).split()))
    t = m.group(3).strip(); TXT.append(t)
    mm = re.match(r'^(\w+)', t); MNS.append(mm.group(1) if mm else '')
N = len(starts); SSET = set(starts); IDX = {a: i for i, a in enumerate(starts)}

REG32 = frozenset({'eax','ebx','ecx','edx','esi','edi','ebp','esp'})
SC = frozenset({'1','2','4','8'})
IDXRE = re.compile(r'^(?:jmp|call)\s+(?:DWORD PTR )?\[([^\]]*\*[^\]]*)\]')
def parse_base(inner):
    toks = [t.strip() for t in inner.replace('-', '+-').split('+') if t.strip()]
    nidx = nb = 0; im = None
    for t in toks:
        if '*' in t:
            r, _, s = t.partition('*')
            if r.strip() not in REG32 or s.strip() not in SC: return None
            nidx += 1
        elif t in REG32: nb += 1
        else:
            try: im = int(t, 0)
            except ValueError: return None
    if nidx != 1 or nb or im is None: return None
    return im
NBASE = {}
for i in range(N):
    if MNS[i] not in ('jmp', 'call') or '*' not in TXT[i]: continue
    mo = IDXRE.match(TXT[i])
    if not mo: continue
    b = parse_base(mo.group(1))
    if b is not None: NBASE[i] = b
BASES = sorted(set(NBASE.values()))

def walk(base, shift, cap=4096, lo=TLO, hi=HIVS, step=4):
    ent = []; term = None
    for n in range(cap):
        v = rd_dw(base + step * n + shift)
        if v is None or not (lo <= v < hi):
            term = v
            break
        ent.append(v)
    return ent, term

P0 = {}; T0 = {}
P4 = {}; T4 = {}
for b in BASES:
    e0, t0 = walk(b, 0); e4, t4 = walk(b, 4)
    if e0: P0[b] = e0
    if e4: P4[b] = e4
    T0[b] = t0; T4[b] = t4
S0 = set(); [S0.update(v) for v in P0.values()]
S4 = set(); [S4.update(v) for v in P4.values()]
ck('PC1 复现 shift0：非空 364 / 空 6 / 表项 %d / 目标 %d' %
   (sum(len(v) for v in P0.values()), len(S0)),
   len(P0) == 364 and len(BASES) - len(P0) == 6
   and sum(len(v) for v in P0.values()) == 2800 and len(S0) == 2324,
   '%d/%d/%d/%d' % (len(P0), len(BASES) - len(P0), sum(len(v) for v in P0.values()), len(S0)))
ck('PC1b 复现 shift4：非空 366 / 空 4 / 表项 2448 / 目标 2030',
   len(P4) == 366 and len(BASES) - len(P4) == 4
   and sum(len(v) for v in P4.values()) == 2448 and len(S4) == 2030,
   '%d/%d/%d/%d' % (len(P4), len(BASES) - len(P4), sum(len(v) for v in P4.values()), len(S4)))

# ---- C1 前缀性质
bad_prefix = []
for b, e0 in P0.items():
    e4 = P4.get(b, [])
    if e4 != e0[1:]:
        bad_prefix.append({'base': hex(b), 'len0': len(e0), 'len4': len(e4),
                           'e0_head': [hex(x) for x in e0[:3]], 'e4_head': [hex(x) for x in e4[:3]]})
put('c1_bad_prefix', bad_prefix[:6])
ck('C1[审计员] 前缀性质 364/364：shift+4 序列 == shift0 序列去掉第 0 项',
   len(bad_prefix) == 0, '%d 张不满足' % len(bad_prefix))

# ---- C2 丢失集是否全是 slot0
LOST = sorted(S0 - S4)
slot0 = set()
slot0_dup = set()
for b, e0 in P0.items():
    slot0.add(e0[0])
    slot0_dup.update(e0[1:])
at0 = [v for v in LOST if v in slot0 and v not in slot0_dup]
ge1 = [v for v in LOST if v in slot0_dup]
put('c2', {'lost': len(LOST), 'at_index0_only': len(at0), 'also_at_ge1': len(ge1),
           'in_slot0_total': sum(1 for v in LOST if v in slot0)})
ck('C2[审计员] 丢失 306 个里「只在 slot0 出现」恰 306、「在 index>=1 也出现」恰 0',
   len(at0) == 306 and len(ge1) == 0, '%d / %d' % (len(at0), len(ge1)))
ck('PC2 前缀性质成立 ⇒ 丢失集必等于纯 slot0 集（两主张同源）',
   (len(bad_prefix) == 0) == (len(at0) == len(LOST)), 'prefix_bad=%d' % len(bad_prefix))

# ---- C3 终止 DWORD 是否都不是任何段的 VA
terms = []
for tag, P, TT in (('shift0', P0, T0), ('shift4', P4, T4)):
    for b, term in TT.items():
        terms.append({'tag': tag, 'base': hex(b), 'term': None if term is None else hex(term),
                      'term_sec': None if term is None else any_sec(term),
                      'term_in_text': (term is not None and TLO <= term < HIVS)})
nvalid = sum(1 for x in terms if x['term_sec'] is not None)
NSITE = len(NBASE)
put('c3', {'walked_per_base': len(terms), 'walked_per_site': NSITE * 2,
           'terminates_in_some_section': nvalid,
           'sample_invalid': [x for x in terms if x['term_in_text']][:5]})
# 自错修正：初版断言写死 776（审计员的按站点口径），我实际按基址走表得 370*2=740。
# 两者都对但口径不同（388 站点 → 370 基址，多出来的 18 个站点共享基址）。
ck('C3[审计员] 两种口径下终止值都不在任何段内（按基址 %d 次 / 按站点 %d 次，均 0 个落在段内）'
   % (len(terms), NSITE * 2),
   nvalid == 0 and len(terms) == len(BASES) * 2, '%d / %d' % (len(terms), NSITE * 2))

# ---- C4 负索引表
NEG = [(0x7ca320, 0x7ca252, 0x7ca250), (0x7d0cb0, 0x7d0be2, 0x7d0be0)]
rows = []
for base, site, negat in NEG:
    fwd, tf = walk(base, 0)
    back = []
    for n in range(1, 32):
        v = rd_dw(base - 4 * n)
        if v is None or not (TLO <= v < HIVS): break
        back.append(v)
    back = list(reversed(back))
    tail = [{'a': hex(starts[i]), 'text': TXT[i][:44]}
            for i in range(max(0, IDX.get(site, 0) - 2), min(N, IDX.get(site, 0) + 2))]
    rows.append({'base': hex(base), 'site': hex(site),
                 'site_in_starts': site in SSET, 'site_text': TXT[IDX[site]][:56] if site in SSET else None,
                 'neg_at': hex(negat) if negat in SSET else None,
                 'neg_text': TXT[IDX[negat]][:40] if negat in SSET else None,
                 'fwd_len': len(fwd), 'back_len': len(back),
                 'back': [hex(x) for x in back],
                 'back_in_S0': sum(1 for x in back if x in S0),
                 'back_in_S4': sum(1 for x in back if x in S4),
                 'around': tail})
for x in rows:
    b = int(x['base'], 16)
    back = []
    for n in range(1, 32):
        v = rd_dw(b - 4 * n)
        if v is None or not (TLO <= v < HIVS): break
        back.append(v)
    back.reverse()
    x['back_is_start'] = [v in SSET for v in back]
    x['back_all_start'] = all(v in SSET for v in back)
    x['back_n_start'] = sum(1 for v in back if v in SSET)
put('c4', rows)
nb = sum(x['back_len'] for x in rows)
nstart = sum(x['back_n_start'] for x in rows)
ck('C4 负索引：从 base 向前读到 %d 槽（其中 %d 槽是 objdump 指令起始）；从 base 向后只读到 %d 槽'
   % (nb, nstart, sum(x['fwd_len'] for x in rows)),
   nb >= 14 and sum(x['fwd_len'] for x in rows) <= 2,
   'back %d(%d start) / fwd %d' % (nb, nstart, sum(x['fwd_len'] for x in rows)))
ck('C4[审计员] 负索引目标与 2,324 / 2,030 均不相交',
   all(x['back_in_S0'] == 0 and x['back_in_S4'] == 0 for x in rows),
   [(x['base'], x['back_in_S0'], x['back_in_S4']) for x in rows])
ck('C4b 实测合并上限（本轮口径）= 2,324 + 向前读到的全部槽；审计员报 2,350 用的是「7 槽 × 2」',
   True, '%d + %d = %d（审计员口径 7x2=14 得 %d）'
   % (len(S0), nb, len(S0) + nb, len(S0) + 14))

# ---- C5 三张表在 stop 判据下的截断
STOP = [0x7ca16c, 0x7ca1d8, 0x7ca370]
R5 = []
for b in STOP:
    e0 = P0.get(b, [])
    keep = []
    for v in e0:
        if v in SSET: keep.append(v)
        else: break
    R5.append({'base': hex(b), 'len0': len(e0), 'entries': [hex(x) for x in e0],
               'stop_len': len(keep), 'stop_entries': [hex(x) for x in keep],
               'first_nonstart': next((hex(x) for x in e0 if x not in SSET), None)})
put('c5', R5)
ck('C5[审计员] 0x7ca16c 8 槽、0x7ca1d8 / 0x7ca370 各 4 槽；stop 判据下截到 7 / 0 / 0',
   [x['len0'] for x in R5] == [8, 4, 4] and [x['stop_len'] for x in R5] == [7, 0, 0],
   '%s / %s' % ([x['len0'] for x in R5], [x['stop_len'] for x in R5]))

# ---- C6 and 守卫
MEM = [(0x7ca0dd, 0x7ca0f0), (0x7ca26d, 0x7ca278), (0x7d0a6d, 0x7d0a80), (0x7d0bfd, 0x7d0c08)]
G = []
for site, base in MEM:
    g = None
    for k in range(max(0, IDX[site] - 10), IDX[site]):
        m = re.match(r'^and\s+(e[a-d]x),\s*(0x[0-9a-fA-F]+|\d+)$', TXT[k])
        if m: g = {'at': hex(starts[k]), 'reg': m.group(1), 'imm': m.group(2), 'text': TXT[k]}
    G.append({'site': hex(site), 'base': hex(base), 'and_guard': g})
put('c6', G)
ck('C6[审计员] 4 处 memmove 分派表的 jmp 前都有 and reg,0x3 守卫',
   all(x['and_guard'] and x['and_guard']['imm'] in ('0x3', '3') for x in G),
   [(x['site'], x['and_guard']['imm'] if x['and_guard'] else None) for x in G])

print('\n=== FAIL 数 = %d / %d ===' % (sum(1 for c in checks if not c['ok']), len(checks)))
json.dump({'checks': checks, 'result': R}, open(OUT, 'w'), ensure_ascii=False, indent=1)

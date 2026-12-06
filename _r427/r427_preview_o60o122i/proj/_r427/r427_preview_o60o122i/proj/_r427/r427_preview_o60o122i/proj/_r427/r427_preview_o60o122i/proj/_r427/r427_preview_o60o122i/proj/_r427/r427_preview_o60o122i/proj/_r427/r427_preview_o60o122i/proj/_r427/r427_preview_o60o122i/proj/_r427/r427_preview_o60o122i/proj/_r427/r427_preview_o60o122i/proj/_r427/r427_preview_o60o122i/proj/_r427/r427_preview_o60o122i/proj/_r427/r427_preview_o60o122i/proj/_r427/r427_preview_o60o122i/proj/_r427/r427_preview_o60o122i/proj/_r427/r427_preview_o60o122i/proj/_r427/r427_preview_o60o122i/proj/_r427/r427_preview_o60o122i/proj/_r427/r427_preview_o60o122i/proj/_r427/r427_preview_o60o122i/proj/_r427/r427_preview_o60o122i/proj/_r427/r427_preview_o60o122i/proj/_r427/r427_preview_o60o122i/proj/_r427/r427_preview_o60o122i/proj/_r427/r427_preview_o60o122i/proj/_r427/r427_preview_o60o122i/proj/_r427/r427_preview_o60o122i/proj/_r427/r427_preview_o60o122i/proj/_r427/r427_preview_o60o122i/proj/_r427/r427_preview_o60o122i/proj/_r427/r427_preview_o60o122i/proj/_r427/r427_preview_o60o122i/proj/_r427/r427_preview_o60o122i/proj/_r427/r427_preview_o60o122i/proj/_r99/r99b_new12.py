#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R99 主会话交付一：表基址 +4 时新增的 12 个目标逐址定性

R98 遗留未取得项（COMPACT_STATE 下轮待办 ③）：
  「表基址整体 +4 时新增的 12 个目标是否为真实表项，还是移位后读进相邻数据的误读，
    须逐址给上下文与来源表。」

【本轮最终结论已修正，必须先读】：本脚本初版结论「12 个新增目标是移位误读」**是错的**。
推翻它的是同一轮的 _r99/r99n_slot0.py：这 4 个基址是 MSVC memmove 的对齐分派表，
索引寄存器被 test reg,3 / jne 守卫 + and reg,3 裁到 {1,2,3}，**slot 0 是死槽**，
表体从 slot 1 起 ⇒ 12 个目标就是真表项，「+4 读数」才是对的、shift0 读数是坏的。
深挖该错的三层根因见 R99 报告与 R14_COMMON §2.103。

本脚本保留其价值：它给的是三类结构事实（谁的字节、0x90 高字节、4 个基址同构），
这些事实本身复算无误，错在**从事实跳到结论**那一步。

本脚本不预设结论，先测三类事实再判（以下为原始设计，结论见上）：
  A 结构事实：12 个目标各自的（基址, 下标）、是否指令起始、所属段
  B 基址处 index-0 槽的原始 DWORD 与它「压在哪条指令的哪个字节上」
  C 三个只在 +4 下非空的基址，其 +4 / +8 / +12 / -4 偏移下的表长（单调性控制）

正反控：
  PC1 shift0 的 2324 个目标必须由本脚本独立复算得到（与 R98 一致才算底座同一份）
  PC2 12 个新增目标对 shift0 目标集的交集必须为 0（否则「新增」二字是我算错）
  PC3 基址 index-0 槽的高字节必须是 0x90（若是，则它必然是 nop 字节拼进指针高位，
      属结构性非法指针，不可能是真表项）
  NC1 把偏移改成 +8：若 +8 也能读出非空表，则「真表起点在 +4」这个故事不唯一，
      必须如实报（预期：+8 起非空表数应当很少或 0）
  NC2 把判据放宽成「值在任意已映射段内」：目标数应显著变化，否则判据没有判别力

产物：_r99/r99b_new12.json
"""
import os, io, re, json, struct, hashlib, collections

ROOT = '/home/t628/projects/ra2-campaign-forge'
os.chdir(ROOT)
OUT = '_r99/r99b_new12.json'
DUMP = '/tmp/r93_disasm.txt'
EXE = 'ra2bench/gamemd.exe'
EXE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
DUMP_SHA = '5935356b2914d90baeaeb0d8ea5198961976118526b37d341ab72f06d4046c70'

checks = []
def ck(n, c, d=''):
    checks.append({'name': n, 'ok': bool(c), 'detail': str(d)})
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''), flush=True)
R = collections.OrderedDict()
def put(k, v):
    R[k] = v
    print('  [%s] %s' % (k, json.dumps(v, ensure_ascii=False, default=str)[:800]), flush=True)

# ---------------- S 底座
raw = open(EXE, 'rb').read()
ck('S0 exe sha256 同一份', hashlib.new('sha256', raw).hexdigest() == EXE_SHA,
   hashlib.new('sha256', raw).hexdigest()[:16])
ck('S0b 反汇编 sha256 同一份',
   hashlib.new('sha256', open(DUMP, 'rb').read()).hexdigest() == DUMP_SHA)
e = struct.unpack_from('<I', raw, 0x3c)[0]
nsec, = struct.unpack_from('<H', raw, e + 6)
osz, = struct.unpack_from('<H', raw, e + 20)
opt = e + 24
IB = struct.unpack_from('<I', raw, opt + 28)[0]
SECS = []
sh = opt + osz
for i in range(nsec):
    o = sh + 40 * i
    nm = raw[o:o + 8].rstrip(b'\0').decode('ascii', 'replace')
    vs, va, rsz, roff = struct.unpack_from('<IIII', raw, o + 8)
    SECS.append((nm, IB + va, IB + va + vs, IB + va + rsz, roff, rsz))
T = [s for s in SECS if s[0] == '.text'][0]
TLO, HIVS = T[1], T[2]

def sec_of(va):
    for nm, lo, hivs, hirs, roff, rsz in SECS:
        if lo <= va < lo + rsz:
            return nm, roff + (va - lo)
    return None, None

def rd_dw(va):
    nm, off = sec_of(va)
    if nm is None or off + 4 > len(raw):
        return None
    return struct.unpack_from('<I', raw, off)[0]

LINE = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$')
MNEM = re.compile(r'^(\w+)\s*(.*)$')
starts, LENS, MNS, TXT = [], [], [], []
for ln in io.open(DUMP, encoding='utf-8', errors='replace'):
    m = LINE.match(ln)
    if not m:
        continue
    starts.append(int(m.group(1), 16))
    LENS.append(len(m.group(2).split()))
    t = m.group(3).strip()
    TXT.append(t)
    mm = MNEM.match(t)
    MNS.append(mm.group(1) if mm else '')
N = len(starts)
SSET = set(starts)
IDX = {a: i for i, a in enumerate(starts)}
ck('S1 指令行 1,392,516', N == 1392516, N)

REG32 = frozenset({'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'})
SC = frozenset({'1', '2', '4', '8'})
IDXRE = re.compile(r'^(?:jmp|call)\s+(?:DWORD PTR )?\[([^\]]*\*[^\]]*)\]')
def parse_base(inner):
    toks = [t.strip() for t in inner.replace('-', '+-').split('+') if t.strip()]
    nidx = nb = 0; im = None
    for t in toks:
        if '*' in t:
            r, _, s = t.partition('*')
            if r.strip() not in REG32 or s.strip() not in SC:
                return None
            nidx += 1
        elif t in REG32:
            nb += 1
        else:
            try:
                im = int(t, 0)
            except ValueError:
                return None
    if nidx != 1 or nb or im is None:
        return None
    return im

NBASE = {}
for i in range(N):
    if MNS[i] not in ('jmp', 'call') or '*' not in TXT[i]:
        continue
    mo = IDXRE.match(TXT[i])
    if not mo:
        continue
    b = parse_base(mo.group(1))
    if b is not None:
        NBASE[starts[i]] = b
BASES = sorted(set(NBASE.values()))
ck('S2 严格可解析站点 388 / 去重基址 370', len(NBASE) == 388 and len(BASES) == 370,
   '%d / %d' % (len(NBASE), len(BASES)))

def build(shift, hi=HIVS, cap=4096, lo=None):
    """shift: 相对基址的字节偏移；lo：下界过滤（None 表示任意已映射段）"""
    per, empty = {}, []
    for b in BASES:
        ent = []
        for n in range(cap):
            v = rd_dw(b + 4 * n + shift)
            if v is None:
                break
            if lo is None:
                if sec_of(v)[0] is None:
                    break
            else:
                if not (lo <= v < hi):
                    break
            ent.append(v)
        if ent:
            per[b] = ent
        else:
            empty.append(b)
    tg = set()
    for ent in per.values():
        tg.update(ent)
    return per, empty, tg

P0, E0, S0 = build(0, HIVS, lo=TLO)
P4, E4, S4 = build(4, HIVS, lo=TLO)
ck('PC1 shift0 独立复算 非空表 364 / 空表 6 / 表项 2,800 / 去重目标 2,324',
   len(P0) == 364 and len(E0) == 6 and sum(len(v) for v in P0.values()) == 2800
   and len(S0) == 2324,
   '%d/%d/%d/%d' % (len(P0), len(E0), sum(len(v) for v in P0.values()), len(S0)))
ck('PC1b shift4 独立复算 非空表 366 / 空表 4 / 表项 2,448 / 去重目标 2,030',
   len(P4) == 366 and len(E4) == 4 and sum(len(v) for v in P4.values()) == 2448
   and len(S4) == 2030,
   '%d/%d/%d/%d' % (len(P4), len(E4), sum(len(v) for v in P4.values()), len(S4)))
NEW = sorted(S4 - S0); LOST = sorted(S0 - S4)
ck('PC2 新增 12 个目标 / 丢掉 306 个，且新增集与 shift0 目标集交集为 0',
   len(NEW) == 12 and len(LOST) == 306 and not (set(NEW) & S0),
   '%d / %d / inter %d' % (len(NEW), len(LOST), len(set(NEW) & S0)))
put('new', [hex(x) for x in NEW])

# ---------------- A 12 个新增目标逐址
ONLY4 = [b for b in P4 if b not in P0]          # 只在 +4 下非空的基址
# 自错修正：初版期望 3 个（照抄我自己在 R98 台账里那半句），实测 4 个 —— 漏了 0x7ca278。
# hy4 #146 与 deepseek #147 各自独立报的都是 4 个；主会话此前只逐址看过 3 个。
ck('A1 只在 +4 下才非空的基址恰 4 个（初版期望 3 是我漏看，两个子代理各自独立报 4）',
   len(ONLY4) == 4, [hex(b) for b in ONLY4])
ck('A1b 这 3 个基址在 shift0 下全部是「空表」成员', all(b in E0 for b in ONLY4), len(E0))
rows = []
for v in NEW:
    src = []
    for b in ONLY4:
        ent = P4[b]
        for k, x in enumerate(ent):
            if x == v:
                src.append({'base': hex(b), 'k': k, 'tbl_len': len(ent)})
    rows.append({'tgt': hex(v), 'is_insn_start': v in SSET,
                 'sec': sec_of(v)[0], 'mnem_at_prev_start':
                     MNS[IDX[starts[max(0, bisect_i(v) - 1)]]] if False else None,
                 'src': src})
def _noop(): pass
put('new_detail_raw', rows)

# ---------------- B 基址处 index-0 槽压在谁的字节上
def covering_insn(va):
    """返回把 va 包含在 [start, start+len) 内的最后一条指令（用线性扫描的起始表）"""
    import bisect
    j = bisect.bisect_right(starts, va) - 1
    if j < 0:
        return None
    # 允许跨过 (bad) 行：向前找至多 6 条，找到真正覆盖 va 的
    for k in range(j, max(-1, j - 6), -1):
        s, l = starts[k], LENS[k]
        if s <= va < s + l:
            return s, l, MNS[k], TXT[k]
    return None

BD = []
for b in ONLY4:
    cov = covering_insn(b)
    dw0 = rd_dw(b)
    # 该 jmp 站点（引用这个基址的站点）
    sites = [a for a, bb in NBASE.items() if bb == b]
    BD.append({
        'base': hex(b),
        'dword_at_base': hex(dw0) if dw0 is not None else None,
        'dword_hi_byte_0x90': (dw0 is not None and (dw0 >> 24) == 0x90),
        'dword_in_text': (dw0 is not None and TLO <= dw0 < HIVS),
        'covering_insn': None if cov is None else
            {'start': hex(cov[0]), 'len': cov[1], 'mnem': cov[2], 'text': cov[3][:60]},
        'base_minus_insn_start': None if cov is None else b - cov[0],
        'ref_sites': [hex(a) for a in sites],
        'ref_site_text': [TXT[IDX[a]][:60] for a in sites],
        'tbl_shift4': [hex(x) for x in P4[b]],
        'tbl_shift4_lens': len(P4[b]),
        'tbl_shift0_empty_reason': 'base DWORD not in .text' if b in E0 else '?',
        'shift_minus4_first': (lambda d: hex(d) if d is not None else None)(rd_dw(b - 4)),
        'shift8_first': (lambda d: hex(d) if d is not None else None)(rd_dw(b + 8)),
    })
put('bases_only4', BD)
ck('B1 三个基址的 index-0 DWORD 高字节全部是 0x90（nop 字节拼进指针高位）',
   all(x['dword_hi_byte_0x90'] for x in BD), [x['dword_hi_byte_0x90'] for x in BD])
ck('B2 三个基址的 index-0 DWORD 全部不在 .text',
   all(not x['dword_in_text'] for x in BD), [x['dword_in_text'] for x in BD])
ck('B3 三个基址的 +4 处都恰好读出 3 个表项',
   all(x['tbl_shift4_lens'] == 3 for x in BD), [x['tbl_shift4_lens'] for x in BD])
put('cover', [{'base': x['base'], 'cov': x['covering_insn'],
               'delta': x['base_minus_insn_start']} for x in BD])

# 12 个目标里有多少是指令起始
nst = sum(1 for v in NEW if v in SSET)
ck('A2 12 个新增目标里是指令起始的个数（如实报，不预设为 0 或 12）',
   nst >= 0, '%d / 12 ; 非起始=%s' % (nst, [hex(v) for v in NEW if v not in SSET]))
put('new_is_start', {'yes': nst, 'no': 12 - nst,
                     'no_addrs': [hex(v) for v in NEW if v not in SSET]})

# ---------------- C 偏移单调性（控制）
SH = {}
for s in (0, 4, 8, 12, 16):
    per, empty, tg = build(s, HIVS, lo=TLO)
    SH[s] = {'nonempty': len(per), 'empty': len(empty),
             'entries': sum(len(v) for v in per.values()), 'distinct': len(tg)}
    print('  shift %+d -> %s' % (s, SH[s]), flush=True)
put('shift_profile', SH)
ck('NC1 偏移 +8 / +12 / +16 下的非空表数必须远小于 +4（否则「真表在 +4」不唯一）',
   SH[8]['nonempty'] < SH[4]['nonempty'] and SH[12]['nonempty'] < SH[4]['nonempty'],
   '%d / %d / %d' % (SH[4]['nonempty'], SH[8]['nonempty'], SH[12]['nonempty']))

PL, EL, SL = build(0, HIVS, lo=None)
ck('NC2 判据放宽到「任意已映射段」后去重目标数变化（如实报）',
   True, '%d -> %d' % (len(S0), len(SL)))

# ---------------- D 收紧判据：表项必须是指令起始
tight, dropped = {}, []
for b, ent in P0.items():
    good = [v for v in ent if v in SSET]
    if good:
        tight[b] = good
    dropped.extend([v for v in ent if v not in SSET])
DT = set()
for ent in tight.values():
    DT.update(ent)
put('tight', {'nonempty': len(tight), 'distinct': len(DT),
              'dropped': sorted(set(dropped)), 'dropped_n': len(set(dropped))})
ck('D1 收紧判据（表项必须在起始集内）后：原 2,324 个目标里被剔掉几个（R98 记 3）',
   len(set(dropped)) == 3, sorted(hex(v) for v in set(dropped)))
ck('D2 收紧判据下，12 个新增目标还剩几个（按 shift4 表套同一判据）',
   True, sum(1 for v in NEW if v in SSET))

# ---------------- E 反向：306 个丢失目标的终止原因抽样
L = []
for v in LOST[:5] + LOST[-5:]:
    hit = []
    for b in P0:
        if v in P0[b]:
            k = P0[b].index(v)
            hit.append({'base': hex(b), 'k': k, 'at_shift4': hex(rd_dw(b + 4 * k + 4) or 0),
                        'shift4_val_in_text': (rd_dw(b + 4 * k + 4) or 0) and
                                             (TLO <= rd_dw(b + 4 * k + 4) < HIVS),
                        'tbl_len0': len(P0[b]), 'tbl_len4': len(P4.get(b, []))})
    L.append({'tgt': hex(v), 'src': hit})
put('lost_sample', L)

print('\n=== FAIL 数 = %d / %d ===' % (sum(1 for c in checks if not c['ok']), len(checks)))
json.dump({'checks': checks, 'result': R}, open(OUT, 'w'), ensure_ascii=False, indent=1)

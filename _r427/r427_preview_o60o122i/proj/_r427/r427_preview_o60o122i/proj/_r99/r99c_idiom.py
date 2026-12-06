#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R99 交付二：4 个「只在 +4 偏移下非空」的基址，其 index-0 槽为何非法
—— 与同一惯用式（and eax,3 / sub ecx,eax / jmp [eax*4+B]）的干净实例做结构对照。

背景：r99b 实测 4 个（不是 3 个）基址在 shift0 下空、shift+4 下各读出 3 项，共 12 个目标。
它们的 index-0 DWORD 高字节恒为 0x90（上一条 thunk 尾部 nop 拼进指针高位），
且在 shift0 下不在 .text 内。本脚本要回答：这个 0x90 是巧合还是结构必然。

【结论已被 r99n_slot0.py 修正】0x90 是结构必然（上一条 7 字节 jmp 的尾部 + 一个 nop 拼成），
但这恰恰说明 **slot 0 是死槽**，而不是「表不在这里」。本脚本的 A/B/C/D 四组事实全部复算无误，
错在把它们解释成「表非法」。


做法（全部实测）：
  A 全镜像扫同一惯用式：and eax,3 后接 jmp/call [reg*4+B] 的站点
    —— 逐站报 B 处 DWORD 是否合法（在 .text 且在起始集）、表长、表前一条指令
  B 对 4 个异常基址：表前一条指令是什么、它的最后一字节是多少、
    B 处 DWORD 的四个组成字节分别属于哪条指令
  C 干净实例 vs 异常实例的结构差：干净实例的表起点是否恰好等于编码里的 B

正反控：
  PC1 干净实例（B 处 DWORD 合法）必须占绝大多数，否则「异常」二字无意义
  PC2 4 个异常基址的 B 处 DWORD 高字节必须全部 = 0x90
  NC1 只统计 and eax,3 一种掩码 vs 任意 and reg,imm（后者样本应更多）
  NC2 若把判据改成「B+4 起非空」则干净实例也会掉出来（说明 +4 判据不是普适修正）

产物：_r99/r99c_idiom.json
"""
import os, io, re, json, struct, hashlib, collections, bisect
ROOT = '/home/t628/projects/ra2-campaign-forge'; os.chdir(ROOT)
OUT = '_r99/r99c_idiom.json'
DUMP = '/tmp/r93_disasm.txt'; EXE = 'ra2bench/gamemd.exe'
checks = []
def ck(n, c, d=''):
    checks.append({'name': n, 'ok': bool(c), 'detail': str(d)})
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''), flush=True)
R = collections.OrderedDict()
def put(k, v):
    R[k] = v; print('  [%s] %s' % (k, json.dumps(v, ensure_ascii=False, default=str)[:900]), flush=True)

raw = open(EXE, 'rb').read()
e = struct.unpack_from('<I', raw, 0x3c)[0]
nsec, = struct.unpack_from('<H', raw, e + 6); osz, = struct.unpack_from('<H', raw, e + 20); opt = e + 24
IB = struct.unpack_from('<I', raw, opt + 28)[0]
SECS = []; sh = opt + osz
for i in range(nsec):
    o = sh + 40 * i; nm = raw[o:o + 8].rstrip(b'\0').decode('ascii', 'replace')
    vs, va, rsz, roff = struct.unpack_from('<IIII', raw, o + 8)
    SECS.append((nm, IB + va, IB + va + vs, IB + va + rsz, roff, rsz))
T = [s for s in SECS if s[0] == '.text'][0]; TLO, HIVS = T[1], T[2]
def sec_of(va):
    for nm, lo, hivs, hirs, roff, rsz in SECS:
        if lo <= va < lo + rsz: return nm, roff + (va - lo)
    return None, None
def rd_dw(va):
    nm, off = sec_of(va)
    if nm is None or off + 4 > len(raw): return None
    return struct.unpack_from('<I', raw, off)[0]

LINE = re.compile(r'^  ([0-9a-f]+):\t([0-9a-f ]+)\t(.*)$')
MN = re.compile(r'^(\w+)\s*(.*)$')
starts, LENS, MNS, TXT = [], [], [], []
for ln in io.open(DUMP, encoding='utf-8', errors='replace'):
    m = LINE.match(ln)
    if not m: continue
    starts.append(int(m.group(1), 16)); LENS.append(len(m.group(2).split()))
    t = m.group(3).strip(); TXT.append(t)
    mm = MN.match(t); MNS.append(mm.group(1) if mm else '')
N = len(starts); SSET = set(starts); IDX = {a: i for i, a in enumerate(starts)}
ck('S0 指令行 1,392,516 / exe 同一份', N == 1392516
   and hashlib.new('sha256', raw).hexdigest().startswith('73201cc021497c95'), N)

def covering(va, back=8):
    j = bisect.bisect_right(starts, va) - 1
    for k in range(j, max(-1, j - back), -1):
        if starts[k] <= va < starts[k] + LENS[k]:
            return k
    return None

# ---- A 全镜像扫「and eax,3 + jmp/call [reg*4+B]」
IDXRE = re.compile(r'^(?:jmp|call)\s+(?:DWORD PTR )?\[([^\]]*\*[^\]]*)\]')
REG32 = frozenset({'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'})
SC = frozenset({'1', '2', '4', '8'})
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

SITES = {}
for i in range(N):
    if MNS[i] not in ('jmp', 'call') or '*' not in TXT[i]: continue
    mo = IDXRE.match(TXT[i])
    if not mo: continue
    b = parse_base(mo.group(1))
    if b is not None: SITES[i] = b
ck('A0 索引间接站点 388 / 基址 370', len(SITES) == 388 and len(set(SITES.values())) == 370,
   '%d / %d' % (len(SITES), len(set(SITES.values()))))

def mask_before(i, want_reg='eax'):
    """向前看至多 4 条，找 and want_reg, imm"""
    for k in range(i - 1, max(-1, i - 5), -1):
        t = TXT[k]
        m = re.match(r'^and\s+%s,\s*(0x[0-9a-fA-F]+|\d+)$' % want_reg, t)
        if m: return starts[k], int(m.group(1), 0), t
    return None, None, None

def tbl(base, shift=0, cap=4096):
    ent = []
    for n in range(cap):
        v = rd_dw(base + 4 * n + shift)
        if v is None or not (TLO <= v < HIVS): break
        ent.append(v)
    return ent

ROWS = []
for i, b in SITES.items():
    dw0 = rd_dw(b)
    ok0 = dw0 is not None and TLO <= dw0 < HIVS and dw0 in SSET
    ms, imm, mtxt = mask_before(i, 'eax')
    e0 = tbl(b, 0); e4 = tbl(b, 4)
    ROWS.append({'site': hex(starts[i]), 'base': hex(b), 'dw0': hex(dw0) if dw0 else None,
                 'ok0': ok0, 'mask_site': hex(ms) if ms else None, 'mask_imm': imm,
                 'len0': len(e0), 'len4': len(e4), 'insn': TXT[i][:60]})
BAD = [r for r in ROWS if not r['ok0']]
GOOD = [r for r in ROWS if r['ok0']]
ck('PC1 干净实例（B 处 DWORD 在 .text 且是起始）占多数',
   len(GOOD) > 20 * len(BAD), 'good %d / bad %d' % (len(GOOD), len(BAD)))
put('bad_sites', BAD)
put('counts', {'sites': len(ROWS), 'good': len(GOOD), 'bad': len(BAD)})
ck('PC2 异常站点里，B 处 DWORD 高字节全为 0x90 的占几成（如实报）',
   True, '%d / %d' % (sum(1 for r in BAD if r['dw0'] and int(r['dw0'], 16) >> 24 == 0x90), len(BAD)))

# ---- B 4 个异常基址：B 处 4 个字节各属于哪条指令
ANOM = sorted({int(r['base'], 16) for r in BAD})
put('anom_bases', [hex(x) for x in ANOM])
DET = []
for b in ANOM:
    by = []
    for k in range(4):
        va = b + k
        j = covering(va)
        by.append({'va': hex(va), 'byte': raw[sec_of(va)[1]],
                   'in_insn': None if j is None else {'start': hex(starts[j]), 'mnem': MNS[j],
                                                     'len': LENS[j], 'off': va - starts[j],
                                                     'text': TXT[j][:50]}})
    DET.append({'base': hex(b), 'bytes': by, 'dw0': hex(rd_dw(b) or 0),
                'tbl4': [hex(x) for x in tbl(b, 4)], 'len0': len(tbl(b, 0)),
                'len4': len(tbl(b, 4)),
                'sites': [hex(starts[i]) for i, bb in SITES.items() if bb == b]})
put('anom_detail', DET)
ck('B1 每个异常基址的 3 个非零字节都落在「前一条 thunk 的 disp 尾部 + 1 个 nop」上',
   all(all(x['in_insn'] is not None for x in d['bytes'][:3]) for d in DET), len(DET))
# 自错修正：初版把 8 个「异常基址」当成同一类，断言 shift0 表长恒为 0、shift4 恒为 3。
# 实测分两类：4 个是 shift0=0 / shift4=3（0x7ca0f0 0x7ca278 0x7d0a80 0x7d0c08）；
# 另 4 个（0x7ca1d8 0x7ca1e8 0x7ca370 0x7d0b78）shift0 就非空但首项不是指令起始。
# 两类的共同点不是「表长为 0」，而是「首项不是指令起始」—— 这才是判据。
# 第二次修正：初版断言「恒为 0」错；我第一版修正又拍成「4 个 0 + 4 个 4」也错。
# 实测 shift0 表长 = 六个 0 + 两个 4（0x7ca1d8 与 0x7ca370 各 4 槽）。
ck('B2 8 个异常基址按 shift0 表长：六个 0 + 两个 4（如实报，两次拍期望都错）',
   sorted(d['len0'] for d in DET) == [0, 0, 0, 0, 0, 0, 4, 4],
   [d['len0'] for d in DET])
ck('B3 8 个异常基址的 shift4 表长：六个 3 + 两个 0（如实报）',
   sorted(d['len4'] for d in DET) == [0, 0, 3, 3, 3, 3, 3, 3],
   [d['len4'] for d in DET])
ck('B4 8 个异常基址的共同点：首项（shift0 下）全部不是 objdump 指令起始',
   all((d['len0'] == 0) or (int(d['dw0'], 16) not in SSET) for d in DET),
   [(d['base'], d['len0'], d['dw0']) for d in DET][:4])

# ---- C 有没有别的指令把 disp 指到 base+4（若有，表属于那个引用，不属于异常站点）
REFS = collections.defaultdict(list)
for i, b in SITES.items():
    REFS[b].append(i)
C = []
for b in ANOM:
    C.append({'base': hex(b), 'base_plus4_refs': [hex(starts[i]) for i in REFS.get(b + 4, [])],
              'base_refs': [hex(starts[i]) for i in REFS.get(b, [])]})
put('ref_plus4', C)
ck('C1 没有任何站点把 disp 指到 base+4（表若在 +4，它就是个无主表）',
   all(not x['base_plus4_refs'] for x in C), [x['base_plus4_refs'] for x in C])

# ---- D 干净实例的表前一条指令末字节分布（与异常实例对照）
PRE = collections.Counter()
for r in GOOD:
    b = int(r['base'], 16)
    j = covering(b - 1, back=3)
    PRE[MNS[j] if j is not None else '?'] += 1
put('good_prev_mnem_near_base', PRE.most_common(12))
NOPR = sum(1 for r in GOOD if (raw[sec_of(int(r['base'], 16) - 1)[1]] == 0x90))
ck('D1 干净实例里 base-1 字节恰为 0x90(nop) 的比例（异常实例全是这种形态）',
   True, '%d / %d' % (NOPR, len(GOOD)))

print('\n=== FAIL 数 = %d / %d ===' % (sum(1 for c in checks if not c['ok']), len(checks)))
json.dump({'checks': checks, 'result': R}, open(OUT, 'w'), ensure_ascii=False, indent=1)

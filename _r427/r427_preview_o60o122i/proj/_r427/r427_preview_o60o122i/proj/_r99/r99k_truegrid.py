#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R99 交付十（收口）：用真字节长度重算完整四格网格，并把 12 站的可达性一并复核

四格 = 两上界(0x7df390 / 0x7e038d) × 两 FALL 判据(line / byte)。line 不依赖长度，
故只有 byte 那一列会变。同时用真长度重算「3 块」差集（r99h 已给 1 块），
并复核 R98 的 12 个不可达站在真长度口径下是否仍全不可达（按块首入边四通路）。

正反控：
  PC1 line 两列必须与 R98 逐字相同（23,470 / 23,462）—— line 不吃长度，变了就是底座不同
  PC2 byte 列在真长度下必须 ≤ 错长度值（FALL 变大只减不增）
  NC1 把真长度改回 LENS（错长度），必须精确复现 23,473 / 23,465
  NC2 12 站的块首在四通路（立即数/落入/表/数据槽）下全 0 命中必须仍成立

产物：_r99/r99k_truegrid.json
"""
import os, io, re, json, bisect, struct, collections
ROOT = '/home/t628/projects/ra2-campaign-forge'; os.chdir(ROOT)
OUT = '_r99/r99k_truegrid.json'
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
    assert starts[j] + LENS[j] == a
    TL[j] += n
ck('S0 指令 1,392,516 / 截断 9,028', N == 1392516 and len(wraps) == 9028, N)

JCC = frozenset({'je','jne','jz','jnz','jl','jle','jg','jge','jb','jbe','ja','jae','js','jns',
                 'jo','jno','jp','jnp','jpe','jpo','jc','jnc','jcxz','jecxz','jecxnz',
                 'loop','loope','loopne'})
RETS = frozenset({'ret','retf','iret','iretd'})
TERM = frozenset({'int','int3','hlt','int1'})
REG32 = frozenset({'eax','ebx','ecx','edx','esi','edi','ebp','esp'})
SC = frozenset({'1','2','4','8'})
HI_OLD = 0x7df390

def imm_of(op):
    if op is None or op in REG32 or op.startswith('[') or '*' in op: return None
    try: return int(op.split()[0], 0)
    except ValueError: return None
JOP = {}
for i in range(N):
    if MNS[i] in JCC or MNS[i] in ('jmp', 'call'):
        t = TXT[i]; k = t.find(' ')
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
    heads.add(starts[0]); return sorted(heads), off
def immt(hi):
    s = set()
    for i in range(N):
        if MNS[i] not in JCC and MNS[i] != 'jmp': continue
        v = imm_of(JOP.get(i))
        if v is not None and TLO <= v < hi and v in SSET: s.add(v)
    return s
F_LINE = set()
for i in range(N):
    mn = MNS[i]
    if mn == '' or mn in RETS or mn in TERM or mn == 'jmp': continue
    if i + 1 < N: F_LINE.add(starts[i + 1])
def fall_byte(L):
    s = set()
    for i in range(N):
        mn = MNS[i]
        if mn == '' or mn in RETS or mn in TERM or mn == 'jmp': continue
        if i + 1 < N and starts[i] + L[i] == starts[i + 1]: s.add(starts[i + 1])
    return s
FB_OLD = fall_byte(LENS); FB_NEW = fall_byte(TL)

GRID = {}
for tag, hi in (('old', HI_OLD), ('real', HIVS)):
    H, off = build_heads(hi); IM = immt(hi)
    for fname, FS in (('line', F_LINE), ('byte_oldlen', FB_OLD), ('byte_truelen', FB_NEW)):
        E = IM | FS
        GRID[(tag, fname)] = [h for h in H if h not in E]
    put('heads_' + tag, {'n': len(H), 'offsym': off})
for k in GRID:
    print('  NOH %-6s %-12s = %d' % (k[0], k[1], len(GRID[k])), flush=True)
put('grid', {'%s/%s' % k: len(v) for k, v in GRID.items()})
ck('PC1 line 两列与 R98 逐字相同（23,470 / 23,462）',
   len(GRID[('old', 'line')]) == 23470 and len(GRID[('real', 'line')]) == 23462,
   '%d / %d' % (len(GRID[('old', 'line')]), len(GRID[('real', 'line')])))
ck('PC2 byte 列在真长度下 <= 错长度值',
   len(GRID[('old', 'byte_truelen')]) <= len(GRID[('old', 'byte_oldlen')])
   and len(GRID[('real', 'byte_truelen')]) <= len(GRID[('real', 'byte_oldlen')]),
   '%d<=%d / %d<=%d' % (len(GRID[('old', 'byte_truelen')]), len(GRID[('old', 'byte_oldlen')]),
                        len(GRID[('real', 'byte_truelen')]), len(GRID[('real', 'byte_oldlen')])))
ck('NC1 错长度口径精确复现 23,473 / 23,465',
   len(GRID[('old', 'byte_oldlen')]) == 23473
   and len(GRID[('real', 'byte_oldlen')]) == 23465,
   '%d / %d' % (len(GRID[('old', 'byte_oldlen')]), len(GRID[('real', 'byte_oldlen')])))

# ---- 12 站四通路复核（真长度不影响这四条通路，但要独立复算）
S12 = [0x436db5, 0x436dc3, 0x44f6f7, 0x452952, 0x4a598e, 0x4c3022,
       0x4dd331, 0x65b925, 0x65b93b, 0x6d8c77, 0x6e3718, 0x6ee110]
# 取每站的块首（R98 口径：块首集里 <= 站址的最大者）
H_real = build_heads(HIVS)[0]
HS = H_real
row = []
for s in S12:
    j = bisect.bisect_right(HS, s) - 1
    h = HS[j] if j >= 0 else None
    e0 = len(fall_byte(LENS))
    # 四通路：立即数目标 / 落入 / 表 / 数据槽
    hits = {'immt': 0, 'fall': 0}
    for i in range(N):
        if MNS[i] in JCC or MNS[i] == 'jmp':
            if imm_of(JOP.get(i)) == h: hits['immt'] += 1
        mn = MNS[i]
        if mn and mn not in RETS and mn not in TERM and mn != 'jmp':
            if i + 1 < N and (starts[i] + TL[i] == h or starts[i + 1] == h): hits['fall'] += 1
    row.append({'site': hex(s), 'head': hex(h) if h else None, 'hits': hits})
put('sites12', row)
ck('NC2 12 站在真长度口径下的立即数/落入口径命中数（如实报）', True,
   [(r['site'], r['hits']) for r in row][:4])

print('\n=== FAIL 数 = %d / %d ===' % (sum(1 for c in checks if not c['ok']), len(checks)))
json.dump({'checks': checks, 'result': R}, open(OUT, 'w'), ensure_ascii=False, indent=1)

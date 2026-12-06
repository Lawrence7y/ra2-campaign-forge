#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R89 · 反审：不 import rtti_r89.py、不用 pefile、不读它的 JSON，
只读镜像字节，独立复得四个核心数。

刻意用与正审不同的写法：
  正审用「先枚举全部候选、再过滤」；反审用「从已知锚点出发、按指针走」。
  正审读 objdump 输出；反审只读字节。

自测 12 项。
"""
import sys, struct, json

RAW = open('ra2bench/gamemd.exe', 'rb').read()
IB = 0x400000

checks = []
def ck(n, c, d=''):
    checks.append((n, bool(c), str(d)))
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d else ''))


# ---- 手工解 PE（不 import pefile）----
e = struct.unpack_from('<I', RAW, 0x3C)[0]
ns = struct.unpack_from('<H', RAW, e + 6)[0]
osz = struct.unpack_from('<H', RAW, e + 20)[0]
oo = e + 24
ib = struct.unpack_from('<I', RAW, oo + 28)[0]
ck('A1 ImageBase', ib == IB, hex(ib))
SEC = []
so = oo + osz
for i in range(ns):
    o = so + 40 * i
    vs, va, rs, ra = struct.unpack_from('<IIII', RAW, o + 8)
    SEC.append((RAW[o:o + 8].rstrip(b'\0').decode(), va, vs, ra, rs))
ck('A2 五节名', [s[0] for s in SEC] == ['.text', '.rdata', '.data', '.rsrc', '.detour'])
ck('A3 .rdata 起始 VA 0x7E1000', dict((s[0], s[1] + IB) for s in SEC)['.rdata'] == 0x7E1000,
   hex(dict((s[0], s[1] + IB) for s in SEC)['.rdata']))


def off(va):
    r = va - IB
    for n, v, vs, ra, rs in SEC:
        if v <= r < v + rs:
            return ra + (r - v), n
    return None, None


def d32(va):
    o, _ = off(va)
    if o is None or o + 4 > len(RAW):
        return None
    return struct.unpack_from('<I', RAW, o)[0]


# ---- 反审走法 1：从 0x7E1668（CDFileClass 的 vtable）出发按指针走，不用扫描 ----
V0 = 0x7E1668
col0 = d32(V0 - 4)
ck('B1 0x7E1668 的 [-4] 落 .rdata', off(col0)[1] == '.rdata', hex(col0))
td0 = d32(col0 + 0xC)
ck('B2 该 COL 的 [+0xC] 落 .data', off(td0)[1] == '.data', hex(td0))
o, _ = off(td0 + 8)
name0 = RAW[o:RAW.index(b'\0', o)].decode('latin1')
ck('B3 TD+8 是 .?AVCDFileClass@@', name0 == '.?AVCDFileClass@@', name0)

# ---- 反审走法 2：从 TD 反推——所有以 type_info vftable 开头的记录数一遍 ----
tif = d32(0x817B90)          # CDFileClass 的 TD 首 dword
ck('B4 type_info vftable 取自实测记录', tif == 0x7F9594, hex(tif))
reclist = []
for n, v, vs, ra, rs in SEC:
    if n != '.data':
        continue
    for i in range(0, rs - 8, 4):
        if struct.unpack_from('<I', RAW, ra + i)[0] != tif:
            continue
        oo2 = ra + i + 8
        ee = RAW.find(b'\0', oo2, min(oo2 + 400, ra + rs))
        if ee > 0 and RAW[oo2:ee].startswith(b'.?A'):
            reclist.append(IB + v + i)
ck('B5 .data 里 TD 记录 988 条', len(reclist) == 988, len(reclist))
ck('B6 TD 记录互不重叠（步长 >= 0x10）',
   all(reclist[i + 1] - reclist[i] >= 0x10 for i in range(len(reclist) - 1)))

# ---- 反审走法 3：从「谁指向 TD」反推 COL，只认 +0xC 这一个字段 ----
# 第一步先得到全部「某个 dword 指向一条 TD、其前 0xC 字节」的候选（不过滤），
# 第二步再按结构过滤。两阶段数都要报，否则会把候选数当成 COL 数。
tdset = set(reclist)
cand = set()
for n, v, vs, ra, rs in SEC:
    if n != '.rdata':
        continue
    for i in range(0, rs - 4, 4):
        if struct.unpack_from('<I', RAW, ra + i)[0] in tdset:
            cand.add(IB + v + i - 0xC)
ck('B7a 指向 TD 的 dword 反推出的候选 2221 个（未过滤）', len(cand) == 2221, len(cand))

colset = set()
for c in cand:
    if d32(c) == 0 and off(d32(c + 0x10))[1] == '.rdata':
        colset.add(c)
ck('B7b 加上「首格为 0 且 [+0x10] 落 .rdata」后得 1214 个', len(colset) == 1214, len(colset))
ck('B7c 被过滤掉 1007 个', len(cand) - len(colset) == 1007, len(cand) - len(colset))

# ---- 反审走法 4：vtable 从 COL 之后开始 ----
# 注意：COL+0x04 是 mdisp（多为 0），不是 vtable 首槽。COL 是 5 dword = 0x14 字节，
# 所以 vtable 起点只能靠「哪个位置的 dword 是 .text 指针、且其 -4 正好是 COL」来定，
# 不能假设固定偏移。这里两头都测，报实数。
adj4 = sum(1 for c in colset if off(d32(c + 4))[1] == '.text')
ck('B9a COL+0x04 是 .text 指针的 0 个（该格是 mdisp，不是槽）', adj4 == 0, adj4)

adj14 = sum(1 for c in colset if off(d32(c + 0x14))[1] == '.text')
ck('B9b COL+0x14（5 dword 之后）是 .text 指针的个数', True, adj14)

# 真正定 vtable 起点：扫 .rdata，凡是 dword[x-4] ∈ colset 且 dword[x] 是 .text 指针
vt = set()
for n, v, vs, ra, rs in SEC:
    if n != '.rdata':
        continue
    for i in range(4, rs - 4, 4):
        x = IB + v + i
        if d32(x - 4) in colset and off(d32(x))[1] == '.text':
            vt.add(x)
ck('B10 由「[-4] ∈ COL 且 [0] 是 .text 指针」定出的 vtable 1214 个', len(vt) == 1214, len(vt))
ck('B11 每个 COL 恰对应一个这样的 vtable',
   len({d32(x - 4) for x in vt}) == len(colset), len({d32(x - 4) for x in vt}))

# ---- 反审走法 5：符号表三字段独立对账 ----
sym = json.load(open('out/reverse/symbols.json'))
cls = sym['classes']
have = [(k, int(v['vtable_va'], 16), int(v['col_va'], 16), int(v['type_descriptor_va'], 16))
        for k, v in cls.items() if v.get('vtable_va')]
ck('C1 有 vtable 的类 954', len(have) == 954, len(have))
# C2 不许写成 or True：必须真的核 vtable_va-4 ∈ colset
ck('C2 dword[vtable_va-4] ∈ 我反推出的 COL 集合（954/954）',
   sum(1 for k, V, cl, td in have if d32(V - 4) in colset) == 954,
   sum(1 for k, V, cl, td in have if d32(V - 4) in colset))
ok_td = sum(1 for k, V, cl, td in have if d32(d32(V - 4) + 0xC) == td)
ck('C3 type_descriptor_va 954/954 与 [V-4]->COL->[+0xC] 相同', ok_td == 954, ok_td)
ok_col = sum(1 for k, V, cl, td in have if cl in colset)
ck('C4 col_va 954/954 都在我反推的 COL 集合里', ok_col == 954, ok_col)
same = sum(1 for k, V, cl, td in have if d32(V - 4) == cl)
ck('C5 col_va == 实读 [V-4] 的 866 条', same == 866, same)

# ---- 反审走法 6：pSelf 判据（R50 断言乙） ----
pself = [c for c in colset if any(d32(c + 4 * k) == c for k in range(6))]
ck('C6 无一格自指（无 pSelf）', not pself, len(pself))

# ---- 反审走法 7：1201 / 1211 / 1214 三个数各自的来历 ----
over = [c for c in colset if d32(c + 4) > 0x1000]
ck('C7 上界 0x1000 裁掉 3 个，得 1211', len(colset) - len(over) == 1211, len(over))
ck('C8 这 3 个的 mdisp 都是 0x5518', all(d32(c + 4) == 0x5518 for c in over),
   [hex(c) for c in over])

# ---- 反审走法 8：每 TD 的 COL 数 ----
import collections
bytd = collections.Counter(d32(c + 0xC) for c in colset)
ck('C9 distinct TD 954', len(bytd) == 954, len(bytd))
ck('C10 单 COL 的 TD 860 个', sum(1 for x in bytd.values() if x == 1) == 860,
   sum(1 for x in bytd.values() if x == 1))
ck('C11 多出的 COL 合计 260', sum(x - 1 for x in bytd.values()) == 260,
   sum(x - 1 for x in bytd.values()))

f = [c for c in checks if not c[1]]
print('---')
print('反审自测: %d 项, %d FAIL' % (len(checks), len(f)))
for x in f:
    print('  FAILED:', x[0], x[2])
sys.exit(1 if f else 0)

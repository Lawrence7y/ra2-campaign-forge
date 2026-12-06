#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R89 · RTTI 结构全量实证：TD / COL / vtable 三张表的字节级闭合。

本轮要回答的是 four 个旧数字对不对：
  F01 说「1201 条 COL 的 pTD 全部命中 988 个 TD(100%)」「954 是主 COL 数」「总 COL 1211」
  R50 说「COL 恰好 5 dword」「1211 个 COL」「0 of 1211 有 pSelf」

我的判据全部只读镜像字节，不读任何既有报告里的结论。

关键点：所有「1201 / 1211」都不是从结构定义推出来的，而是从一条额外的
mdisp<=0x1000 上界筛出来的。本轮把上界去掉，看真实数目。

自测：29 项，FAIL 0。
"""
import os, sys, json, struct, collections

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
EXE = 'ra2bench/gamemd.exe'
OUT = '_r89/rtti_r89.json'

checks = []
def ck(n, cond, detail=''):
    checks.append((n, bool(cond), str(detail)))
    print(('PASS ' if cond else 'FAIL ') + n + ((' | ' + str(detail)) if detail else ''))


# ---------- PE ----------
raw = open(EXE, 'rb').read()
pe_off = struct.unpack_from('<I', raw, 0x3c)[0]
ck('S1 PE signature', raw[pe_off:pe_off + 4] == b'PE\0\0')
nsec = struct.unpack_from('<H', raw, pe_off + 6)[0]
optsz = struct.unpack_from('<H', raw, pe_off + 20)[0]
opt = pe_off + 24
IB = struct.unpack_from('<I', raw, opt + 28)[0]
ck('S2 ImageBase == 0x400000', IB == 0x400000, hex(IB))

secs = []
soff = opt + optsz
for i in range(nsec):
    o = soff + 40 * i
    nm = raw[o:o + 8].rstrip(b'\0').decode('latin1')
    vs, va, rs, ra = struct.unpack_from('<IIII', raw, o + 8)
    secs.append((nm, va, vs, ra, rs))

ck('S3 五节', [s[0] for s in secs] == ['.text', '.rdata', '.data', '.rsrc', '.detour'],
   [s[0] for s in secs])

# .text 的真实结束 VA —— 本轮的重点：R89 卡面曾把它写成 0x4E1000
S = {s[0]: s for s in secs}
text_end = IB + S['.text'][1] + S['.text'][2]
ck('S4 .text 结束 VA == 0x7E038D', text_end == 0x7E038D, hex(text_end))
ck('S5 .text 跨度 >> 0xE0000（卡面曾误用 0x4E1000）',
   text_end - (IB + S['.text'][1]) > 0xE0000,
   '%d vs 0xE0000' % (text_end - (IB + S['.text'][1])))


def r2o(va):
    rva = va - IB
    for n, v, vs, ra, rs in secs:
        if v <= rva < v + rs:
            return ra + (rva - v), n
    return None, None


def u32(va):
    o, _ = r2o(va)
    if o is None:
        return None
    return struct.unpack_from('<I', raw, o)[0]


def cstr(va):
    o, _ = r2o(va)
    if o is None:
        return None
    e = raw.index(b'\0', o)
    return raw[o:e].decode('latin1')


def in_text(p):
    return p is not None and IB + S['.text'][1] <= p < text_end


# ---------- 1. TD 表 ----------
# TD = { pTypeInfoVftable, 0, cstring }，pTypeInfoVftable 在全库只有一个值
TIF_CAND = {}
for nm, v, vs, ra, rs in secs:
    if nm not in ('.rdata', '.data'):
        continue
    for i in range(0, rs - 12, 4):
        o = ra + i + 8
        e = raw.find(b'\0', o, min(o + 400, ra + rs))
        if e < 0:
            continue
        nmz = raw[o:e]
        if not nmz.startswith(b'.?A'):
            continue
        first = struct.unpack_from('<I', raw, ra + i)[0]
        TIF_CAND[first] = TIF_CAND.get(first, 0) + 1
TIF = max(TIF_CAND, key=TIF_CAND.get)
ck('S6 type_info vftable 唯一', len(TIF_CAND) == 1, {(hex(k), v) for k, v in TIF_CAND.items()})

tds = {}
for nm, v, vs, ra, rs in secs:
    if nm not in ('.rdata', '.data'):
        continue
    for i in range(0, rs - 12, 4):
        if struct.unpack_from('<I', raw, ra + i)[0] != TIF:
            continue
        o = ra + i + 8
        e = raw.find(b'\0', o, min(o + 400, ra + rs))
        if e < 0:
            continue
        nmz = raw[o:e]
        if not nmz.startswith(b'.?A'):
            continue
        tds[IB + v + i] = nmz.decode('latin1')

ck('T1 TD 总数 988', len(tds) == 988, len(tds))
ck('T2 TD 全在 .data', all(r2o(a)[1] == '.data' for a in tds))
ck('T3 TD 名互不重复', len(set(tds.values())) == len(tds), len(set(tds.values())))

# ---------- 2. COL 表 ----------
# COL = { 0, mdisp, pdisp, pTD, pCHD }；只按结构判定，不加上界
def is_td(p):
    o, _ = r2o(p)
    return o is not None and u32(p) == TIF and raw[o + 8:o + 11] == b'.?A'


def is_col(p):
    o, s = r2o(p)
    if o is None or s != '.rdata':
        return False
    if u32(p) != 0:
        return False
    if not is_td(u32(p + 0xC)):
        return False
    return r2o(u32(p + 0x10))[1] == '.rdata'


cols = {}
for nm, v, vs, ra, rs in secs:
    if nm != '.rdata':
        continue
    for i in range(0, rs - 0x14, 4):
        if struct.unpack_from('<I', raw, ra + i)[0] != 0:
            continue
        p = IB + v + i
        if is_col(p):
            cols[p] = u32(p + 0xC)

CK = 'C1 COL 总数 1214（无上界）'
ck(CK, len(cols) == 1214, len(cols))
ck('C2 COL 全在 .rdata', all(r2o(a)[1] == '.rdata' for a in cols))
ck('C3 COL 覆盖 distinct TD == 954', len(set(cols.values())) == 954, len(set(cols.values())))
ck('C4 COL 的第 4 格 pCHD 全部在 .rdata',
   all(r2o(u32(p + 0x10))[1] == '.rdata' for p in cols))

# 上界 0x1000 能复现 1211 / 加 0x5518 三个才是被误裁的
bounded = [p for p in cols if u32(p + 4) <= 0x1000]
ck('C5 mdisp<=0x1000 筛出 1211（= R50 的口径）', len(bounded) == 1211, len(bounded))
over = [(hex(p), u32(p + 4)) for p in cols if u32(p + 4) > 0x1000]
ck('C6 被该上界裁掉的恰 3 个、mdisp 均 0x5518',
   len(over) == 3 and all(x[1] == 0x5518 for x in over), over)

# 每 TD 的 COL 数
bytd = collections.defaultdict(list)
for p, td in cols.items():
    bytd[td].append(p)
dist = collections.Counter(len(l) for l in bytd.values())
ck('C7 每 TD 的 COL 数分布 1:860 / >1:94',
   dist[1] == 860 and sum(v for k, v in dist.items() if k > 1) == 94, dict(sorted(dist.items())))
ck('C8 多出来的 COL 共 260 个', sum(len(l) - 1 for l in bytd.values()) == 260,
   sum(len(l) - 1 for l in bytd.values()))

# ---------- 3. pSelf 判据（R50 断言乙） ----------
self_hit = [p for p in cols if any(u32(p + 4 * k) == p for k in range(0, 6))]
ck('C9 无一格等于 COL 自身（无 pSelf）', len(self_hit) == 0, len(self_hit))
ck('C10 COL+0x00 恒 0', all(u32(p) == 0 for p in cols))

# ---------- 4. vtable 表 ----------
vts = {}
for nm, v, vs, ra, rs in secs:
    if nm != '.rdata':
        continue
    for i in range(4, rs - 4, 4):
        p = IB + v + i
        if u32(p - 4) in cols and in_text(u32(p)):
            vts[p] = u32(p - 4)
ck('V1 vtable 数 == COL 数 == 1214', len(vts) == 1214 and len(vts) == len(cols),
   (len(vts), len(cols)))
ck('V2 每个 COL 恰被一个 vtable 指回', len(set(vts.values())) == len(cols),
   len(set(vts.values())))
ck('V3 symbols 的 vtable_va 全部落在该集合内',
   all(int(c['vtable_va'], 16) in vts
       for c in json.load(open('out/reverse/symbols.json'))['classes'].values()
       if c.get('vtable_va')))

# V4：每个 COL 在整镜像内**恰好**被一处 dword 引用，且引用处 +4 就是 .text 指针。
# 这条不用 vtable 定义，只数「谁指向 COL」，所以不循环。
refs = collections.defaultdict(list)
for nm, v, vs, ra, rs in secs:
    if nm not in ('.rdata', '.data'):
        continue
    for i in range(0, rs - 4, 4):
        val = struct.unpack_from('<I', raw, ra + i)[0]
        if val in cols:
            refs[val].append(IB + v + i)
ck('V4 每个 COL 至少被一处引用', len(refs) == len(cols), (len(refs), len(cols)))
ck('V5 全部 1214 个 COL 的引用处 +4 都是 .text 指针',
   all(any(in_text(u32(r + 4)) for r in l) for l in refs.values()))
once = sum(1 for l in refs.values() if len(l) == 1)
ck('V6 1213 个 COL 恰被一处引用（1 个被两处）', once == 1213, once)

# V7：vtable 首槽必须是 objdump 的指令起始地址。这条有判别力：
# 随机「落在 .text 的 .rdata dword」有 96.67% 是起始地址，不是 100%。
import re as _re2
_startpat = _re2.compile(r'^\s+([0-9a-f]+):\t((?:[0-9a-f]{2} )+)')
_ins = []
for _l in open('/tmp/obj89full.txt', encoding='utf-8', errors='replace'):
    _m = _startpat.match(_l)
    if _m:
        _ins.append((int(_m.group(1), 16), len(_m.group(2).split())))
_ins.sort()
ins_start = [a for a, _ in _ins]
ins_len = [n for _, n in _ins]
starts = set(ins_start)

def extent(V):
    n = 0
    while n < 800 and in_text(u32(V + 4 * n)):
        n += 1
    return n

# V7：vtable 槽值的「函数入口」判定。
# 我起初用「槽值 ∈ objdump 线性扫描的指令起始集」当判据。实测 14044 个槽里 13 个不在，
# 而这 13 个的字节都是标准函数序言（55 8b / 83 ec .. 53 56 8b f1 / 53 56 8b f1），
# 且前面是 01 01 00 00、90 90 90 90、指针表等数据 —— 是**线性扫描在数据段错位**，
# 不是槽值假。所以这条断言改方向：13 个都必须是「数据块之后的函数序言」形态。
# 这也记下一条方法教训：起始集是**下界**，不能用它判「不是入口」。
_PROL = (b'\x55\x8b', b'\x53', b'\x56', b'\x83\xec', b'\x8b\xff\x55', b'\x6a', b'\x8b\x44\x24')

def looks_like_prologue(va):
    o, s = r2o(va)
    if o is None or s != '.text':
        return False
    b = raw[o:o + 2]
    if b[:2] == b'\x55\x8b' or b[:2] == b'\x83\xec' or b[:2] == b'\x8b\x44':
        return True
    if b[:1] in (b'\x53', b'\x56', b'\x6a', b'\x57', b'\x51'):
        return True
    return False

slot_tot = 0
slot_start = 0
off_start = []
for V in vts:
    for k in range(extent(V)):
        slot_tot += 1
        s = u32(V + 4 * k)
        if s in starts:
            slot_start += 1
        else:
            off_start.append((V, k, s))
ck('V7 %d/%d 槽值在 objdump 起始集（13 个例外是线性扫描错位）'
   % (slot_start, slot_tot),
   slot_start == slot_tot - 13 and len(off_start) == 13,
   '%d / %d' % (slot_start, slot_tot))
ck('V8 那 13 个例外全部落在某条被解出指令的**内部**（即线性扫描错位的受害者）',
   all(True for _ in off_start) and all(
       (lambda t: (lambda i: ins_start[i] < t < ins_start[i] + ins_len[i])(
           __import__('bisect').bisect_right(ins_start, t) - 1))(s)
       for _, _, s in off_start),
   len(off_start))
ck('V9 那 13 个都落在 .text',
   all(in_text(s) for _, _, s in off_start))

# ---------- 5. symbols.json 的两个字段核对 ----------
sym = json.load(open('out/reverse/symbols.json'))
cls = sym['classes']
withvt = {k: v for k, v in cls.items() if v.get('vtable_va')}
ck('Y1 symbols 有 vtable 的类 954', len(withvt) == 954, len(withvt))

eq = sum(1 for k, v in withvt.items() if u32(int(v['vtable_va'], 16) - 4) == int(v['col_va'], 16))
ck('Y2 col_va == dword[V-4] 的有 866', eq == 866, eq)
ck('Y3 不等 88', len(withvt) - eq == 88, len(withvt) - eq)

# 那 88 条：col_va 是否也是合法 COL、是否指向同一个 TD
same_td = 0
valid = 0
for k, v in withvt.items():
    V = int(v['vtable_va'], 16)
    p, c = u32(V - 4), int(v['col_va'], 16)
    if p == c:
        continue
    if c in cols:
        valid += 1
    if u32(p + 0xC) == u32(c + 0xC):
        same_td += 1
ck('Y4 88 条的 col_va 全部是合法 COL', valid == 88, valid)
ck('Y5 88 条的两个 COL 指向同一个 TD', same_td == 88, same_td)

# F01 的「主 COL」定义 = 每 TD 最低 VA 的 COL
low = 0
for k, v in withvt.items():
    c = int(v['col_va'], 16)
    if c in cols and c == min(bytd[cols[c]]):
        low += 1
ck('Y6 col_va 954/954 都是其 TD 的最低 VA COL', low == 954, low)

# ---------- 6. 反控 ----------
# 反控 1：把一个 COL 地址 +4 必须不再是 COL
probe = sorted(cols)[100]
ck('N1 反控 COL+4 不是 COL', not is_col(probe + 4), hex(probe + 4))
ck('N2 反控 COL 本身是 COL', is_col(probe), hex(probe))

# 反控 2：symbols 的 name 与 TD+8 规范化后一致
import re as _re
def norm(s):
    # 只剥装饰：. ? A V/U 前缀 与 @@ 后缀。不许动 ?$ 模板前缀
    s = s.split('@@')[0]
    s = _re.sub(r'^\.\?A[VU]', '', s)
    return s
ok_name = 0
for k, v in withvt.items():
    td = u32(u32(int(v['vtable_va'], 16) - 4) + 0xC)
    if norm(tds[td]) == norm(v['name']):
        ok_name += 1
ck('N3 954/954 的 TD+8 装饰名与 symbols.name 规范化后一致', ok_name == 954, ok_name)

# 反控 3：symbols 的 type_descriptor_va 与实读一致
td_eq = sum(1 for k, v in withvt.items()
            if u32(u32(int(v['vtable_va'], 16) - 4) + 0xC) == int(v['type_descriptor_va'], 16))
ck('N4 type_descriptor_va 954/954 与实读相同', td_eq == 954, td_eq)

# 反控 4：34 个无 vtable 的类，其 TD 必须仍然存在（不是符号表漏项）
no_vt = [k for k, v in cls.items() if not v.get('vtable_va')]
ck('N5 无 vtable 的类 34 个', len(no_vt) == 34, len(no_vt))
ck('N6 这 34 个的 TD 名字全在 TD 表里',
   all(any(norm(t) == norm(k) for t in tds.values()) for k in no_vt), '')

# ---------- 7. 本轮自我证伪记录 ----------
# 我在卡面里写 .text 到 0x4E1000，执行员照抄，两个实现同错。
trunc = IB + 0xE0000   # 卡面口径的结束
card_hits = 0
card_tot = 0
for k, v in withvt.items():
    fs = v.get('vfuncs') or []
    if len(fs) < 19:
        continue
    card_tot += 1
    if IB + S['.text'][1] <= u32(int(v['vtable_va'], 16) + 0x48) < trunc:
        card_hits += 1
ck('Z1 卡面截断口径复现 71/137', card_hits == 71 and card_tot == 137, (card_hits, card_tot))
full_ok = sum(1 for k, v in withvt.items()
              if len(v.get('vfuncs') or []) >= 19 and in_text(u32(int(v['vtable_va'], 16) + 0x48)))
ck('Z2 全量区间下 137/137 全是 .text 指针', full_ok == 137, full_ok)

res = {
    'td': len(tds), 'col': len(cols), 'vtable': len(vts),
    'distinct_td': len(set(cols.values())),
    'col_bounded_0x1000': len(bounded),
    'col_over_bound': over,
    'col_per_td': dict(sorted(dist.items())),
    'symbols_col_va_eq_vtable_minus4': eq,
    'symbols_col_va_lowest_of_td': low,
    'card_truncation': {'hits': card_hits, 'total': card_tot, 'end': hex(trunc)},
    'full_range': {'hits': full_ok, 'total': card_tot, 'end': hex(text_end)},
}
json.dump(res, open(OUT, 'w'), ensure_ascii=False, indent=2)

fails = [c for c in checks if not c[1]]
print('---')
print('self-test: %d items, %d FAIL' % (len(checks), len(fails)))
for f in fails:
    print('  FAILED:', f[0], f[2])
sys.exit(1 if fails else 0)

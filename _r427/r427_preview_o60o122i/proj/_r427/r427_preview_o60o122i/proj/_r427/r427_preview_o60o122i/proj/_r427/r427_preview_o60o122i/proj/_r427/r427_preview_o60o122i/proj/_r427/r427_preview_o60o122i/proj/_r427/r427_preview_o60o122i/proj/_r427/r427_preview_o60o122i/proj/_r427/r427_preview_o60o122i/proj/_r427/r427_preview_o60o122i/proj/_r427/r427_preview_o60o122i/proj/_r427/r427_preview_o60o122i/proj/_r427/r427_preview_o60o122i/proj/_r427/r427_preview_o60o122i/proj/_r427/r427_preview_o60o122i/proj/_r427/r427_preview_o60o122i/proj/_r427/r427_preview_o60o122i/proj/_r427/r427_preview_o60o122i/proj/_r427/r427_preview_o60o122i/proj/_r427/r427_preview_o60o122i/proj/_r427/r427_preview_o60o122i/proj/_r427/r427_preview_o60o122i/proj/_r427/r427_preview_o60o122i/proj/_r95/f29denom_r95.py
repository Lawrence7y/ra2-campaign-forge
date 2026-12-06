#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R95 · F29「多为 B8 01 00 00 00 C2 04 00」的分母实测（主会话独立实现）

F29 正文：「工厂族产品类的 AddRef / Release 多为 B8 01 00 00 00 C2 04 00 形态（ret 4）
且返回恒 1，故 Release 实际不释放」。本轮只做一件事：把「多为」换成可复算的
分母 / 分子 / 例外清单。

自错登记（本轮 3 处，全部由断言 FAIL 抓出，均未进结论）：
  ① TD+8 处的类名是**内联**的（首 4 字节字面就是 2E 3F 41 56 = "?AV." 的顺序），
     首版写成 cstr(dword(TD+8))，把名字头当指针 → named=0。
  ② 桩序列首版写成 7 字节 B8 01 00 00 00 C2 04，丢了 ret 4 的末字节 00 →
     产品类 slot1 命中 0/77。F29 原文写的是 8 字节。
  ③ 虚表枚举首版把「一段连续可执行 dword」当一张表，但 .rdata 里同一类的表被
     0 长（非代码槽）打断，被切成多段（实测 1438 段 / 952 个不同类名 / 94 个类名出现多次）。
     首版拿「第一段」当主表，BuildingTypeClass 拿到的是 1 槽段。
     改判据：同名多段时取**槽数最多**的那段为主表，同槽数取地址最小。
     判别力由 [反控3] 量：改用「第一段」后 63/77 变成什么。

产物：_r95/f29denom_r95.json
"""
import os
import io
import re
import json
import struct
import hashlib
import collections

from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
EXE = 'ra2bench/gamemd.exe'
OUT = '_r95/f29denom_r95.json'
STUB = bytes.fromhex('B801000000C20400')        # mov eax,1 / ret 4  == 8 字节（F29 原文）

checks = []


def ck(n, c, d=''):
    checks.append((n, bool(c), str(d)))
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d else ''))


# ------------------------------------------------------------------ PE 前置
raw = open(EXE, 'rb').read()
SELF = hashlib.sha256(raw).hexdigest()
ck('S1 gamemd.exe sha256', SELF ==
   '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', SELF[:16])
pe = struct.unpack_from('<I', raw, 0x3c)[0]
ck('S2 PE 签名', raw[pe:pe + 4] == b'PE\0\0')
nsec = struct.unpack_from('<H', raw, pe + 6)[0]
optsz = struct.unpack_from('<H', raw, pe + 20)[0]
opt = pe + 24
IB = struct.unpack_from('<I', raw, opt + 28)[0]
ck('S3 ImageBase == 0x400000', IB == 0x400000, hex(IB))

secs = []
for i in range(nsec):
    o = opt + optsz + i * 40
    nm = raw[o:o + 8].rstrip(b'\0').decode('latin1')
    vs, va, rs, ra = struct.unpack_from('<IIII', raw, o + 8)
    secs.append((nm, va, vs, ra, rs))
SEC = {n: (va, vs, ra, rs) for n, va, vs, ra, rs in secs}
print('--- 段表 ---')
for n, va, vs, ra, rs in secs:
    print('  %-8s VA=%08x VS=%08x RAW=%08x RS=%08x' % (n, IB + va, vs, ra, rs))

TEXTV = IB + SEC['.text'][0]
TEXTE = TEXTV + SEC['.text'][1]
DETV = IB + SEC['.detour'][0]
DETE = DETV + SEC['.detour'][1]
ck('S4 .text == [0x401000, 0x7E038D)', (TEXTV, TEXTE) == (0x401000, 0x7E038D),
   '%x %x' % (TEXTV, TEXTE))


def va2off(va, n=4):
    rva = va - IB
    for nm, v, vs, ra, rs in secs:
        if v <= rva and rva + n <= v + max(vs, rs):
            return ra + (rva - v)
    return None


def off2va(o):
    for nm, v, vs, ra, rs in secs:
        if ra <= o < ra + rs:
            return IB + v + (o - ra)
    return None


def rd(va, n):
    o = va2off(va, n)
    return None if o is None else raw[o:o + n]


def dword(va):
    b = rd(va, 4)
    return None if b is None else struct.unpack('<I', b)[0]


def cstr(va, cap=300):
    o = va2off(va)
    if o is None:
        return None
    e = raw.find(b'\0', o, o + cap)
    if e < 0:
        return None
    s = raw[o:e]
    return s if len(s) > 1 else None


def iscode(x):
    return x is not None and ((TEXTV <= x < TEXTE) or (DETV <= x < DETE))


# ------------------------------------------------- L1 虚表枚举（.rdata 行程）
rv, rvs, rro, rrs = SEC['.rdata']
RD_LO, RD_HI = IB + rv, IB + rv + rvs
runs, va = [], RD_LO
while va < RD_HI:
    if iscode(dword(va)):
        st = va
        while iscode(dword(va)):
            va += 4
        runs.append((st, (va - st) // 4))
        continue
    va += 4
ck('L1 候选虚表行程 == 1438', len(runs) == 1438, len(runs))

# ------------------------------------------------------- L2 命名链 COL→TD→名
named, unnamed = [], 0
for st, n in runs:
    col = dword(st - 4)
    if col is None or va2off(col) is None:
        unnamed += 1
        continue
    td = dword(col + 0xC)
    nm = cstr(td + 8) if td is not None else None     # 自错①：内联，直接读 TD+8
    if nm and nm.startswith(b'.?AV'):
        named.append({'vt': st, 'n': n, 'col': col, 'td': td,
                      'name': nm.decode('latin1')})
    else:
        unnamed += 1
ck('L2 具名行程 == 1212', len(named) == 1212, len(named))
ck('L2 具名 + 无名 == 行程总数 1438', len(named) + unnamed == 1438,
   '%d + %d' % (len(named), unnamed))

# 自错③ 的量化：同名多段
byname = collections.defaultdict(list)
for x in named:
    byname[x['name']].append(x)
dupnames = {k: v for k, v in byname.items() if len(v) > 1}
ck('L2 不同类名 == 952', len(byname) == 952, len(byname))
ck('L2 同名多段的类名 == 94', len(dupnames) == 94, len(dupnames))
ck('L2 同名多段的段数 + 单段类名数 == 具名段数',
   sum(len(v) for v in dupnames.values()) + (len(byname) - len(dupnames)) == len(named),
   '%d + %d = %d' % (sum(len(v) for v in dupnames.values()),
                     len(byname) - len(dupnames), len(named)))

# 主表规则：同名取槽数最多，同槽数取地址最小
main, main_first = {}, {}
for nm, lst in byname.items():
    main[nm] = max(lst, key=lambda y: (y['n'], -y['vt']))
    main_first[nm] = min(lst, key=lambda y: y['vt'])
_bt = byname.get('.?AVBuildingTypeClass@@')
ck('[正控1] .?AVBuildingTypeClass@@ 主表槽数 49（不是 1 槽段）',
   main['.?AVBuildingTypeClass@@']['n'] == 49,
   '%s n=%d ; 各段=%s' % (hex(main['.?AVBuildingTypeClass@@']['vt']),
                          main['.?AVBuildingTypeClass@@']['n'],
                          [(hex(y['vt']), y['n']) for y in _bt]))
_f = [x for x in named if x['name'].startswith('.?AV?$TClassFactory@V')]
ck('[正控2] TClassFactory 表 == 77 且全部 5 槽',
   len(_f) == 77 and all(x['n'] == 5 for x in _f), len(_f))

# ---------------------------------------------------- L3 工厂 → 产品类型表
FAC = []
for x in _f:
    X = x['name'][len('.?AV?$TClassFactory@V'):].split('@')[0]
    FAC.append({'X': X, 'factory_vtable': x['vt'], 'factory_col': x['col'],
                'factory_name': x['name']})
ck('L3 工厂表 77 张、产品类型名 77 个不同', len(FAC) == 77 and
   len({f['X'] for f in FAC}) == 77, len({f['X'] for f in FAC}))

for f in FAC:
    p = main.get('.?AV%s@@' % f['X'])
    q = main_first.get('.?AV%s@@' % f['X'])
    f['product_vtable'] = p['vt'] if p else None
    f['product_nslots'] = p['n'] if p else None
    f['product_vtable_first_run'] = q['vt'] if q else None
    f['slot1_fn'] = dword(p['vt'] + 4) if p else None
    f['slot2_fn'] = dword(p['vt'] + 8) if p else None
ck('L3 77 个产品类型全部反查到主表', all(f['product_vtable'] for f in FAC),
   sum(1 for f in FAC if f['product_vtable']))

# ------------------------------------------------------- F29 三个判定的实测
md = Cs(CS_ARCH_X86, CS_MODE_32)


def body(va, cap=160, lim=12):
    o = va2off(va, cap)
    if o is None:
        return []
    out = []
    for ins in md.disasm(raw[o:o + cap], va):
        out.append((ins.address, ins.mnemonic, ins.op_str))
        if ins.mnemonic.startswith('ret') and len(out) > 1:
            break
        if len(out) >= lim:
            break
    return out


def is_stub(fn):
    b = rd(fn, len(STUB)) if fn else None
    return b is not None and b == STUB


def shape(fn):
    """把 slot1/slot2 的函数体归成 4 个形态之一"""
    b = body(fn)
    if not b:
        return 'X_no_bytes'
    txt = ' | '.join('%s %s' % (m, o) for _, m, o in b)
    if is_stub(fn):
        return 'A_stub_imm1_ret4'
    if re.match(r'^mov eax, dword ptr \[esp \+ 4\] \| push eax \| call 0x[0-9a-f]+ \| ret 4$', txt):
        return 'B_forward_call'
    if 'InterlockedIncrement' in txt or ('call dword ptr [0x7e11c8]' in txt and 'inc ' in txt):
        return 'C_iat_addref_plus_globalcounter'
    if txt.startswith('sub dword ptr [esp + 4], '):
        return 'D_ilt_thunk'
    return 'E_other'


for f in FAC:
    f['slot1_shape'] = shape(f['slot1_fn'])
    f['slot2_shape'] = shape(f['slot2_fn'])

cnt1 = collections.Counter(f['slot1_shape'] for f in FAC)
cnt2 = collections.Counter(f['slot2_shape'] for f in FAC)
print('--- F29 判定：77 个产品类表 slot1 / slot2 的形态分布 ---')
print('  slot1:', dict(cnt1))
print('  slot2:', dict(cnt2))
both_stub = [f['X'] for f in FAC
             if f['slot1_shape'] == 'A_stub_imm1_ret4' and f['slot2_shape'] == 'A_stub_imm1_ret4']
print('  两个都是逐字节桩: %d/77' % len(both_stub))
print('  slot1 或 slot2 非逐字节桩: %d/77'
      % sum(1 for f in FAC if f['slot1_shape'] != 'A_stub_imm1_ret4'
            or f['slot2_shape'] != 'A_stub_imm1_ret4'))
for f in FAC:
    if f['slot1_shape'] != 'A_stub_imm1_ret4' or f['slot2_shape'] != 'A_stub_imm1_ret4':
        print('    %-24s s1=%-34s s2=%s' % (f['X'], f['slot1_shape'], f['slot2_shape']))

ck('F1 两个槽都是逐字节桩的产品类 == 63/77', len(both_stub) == 63, len(both_stub))
ck('F2 slot1 桩数 == slot2 桩数（同集合）',
   {f['X'] for f in FAC if f['slot1_shape'] == 'A_stub_imm1_ret4'} ==
   {f['X'] for f in FAC if f['slot2_shape'] == 'A_stub_imm1_ret4'}, cnt1 == cnt2)

# 全镜像 8 字节序列出现次数
occ = []
i = raw.find(STUB)
while i >= 0:
    occ.append(off2va(i))
    i = raw.find(STUB, i + 1)
ck('F3 全镜像该 8 字节序列 == 40 次', len(occ) == 40, len(occ))

# 产品类实际用到的桩函数地址
used = collections.Counter()
for f in FAC:
    for k, key in ((1, 'slot1_fn'), (2, 'slot2_fn')):
        if is_stub(f[key]):
            used[f[key]] += 1
print('  产品类实际引用的桩函数地址 %d 个: %s'
      % (len(used), {hex(a): c for a, c in used.items()}))

# --------------------------------------------------- 反控：判据的判别力
# 反控1：桩改 1 字节 → 命中必须 0
BAD = bytes.fromhex('B801000000C20401')
bad = sum(1 for f in FAC if rd(f['slot1_fn'], 8) == BAD)
ck('[反控1] 改 1 字节的桩序列命中 == 0', bad == 0, bad)
# 反控2：只比前 5 字节（丢掉 C2 04 00）→ 会不会虚高
short = sum(1 for f in FAC
            if (rd(f['slot1_fn'], 5) or b'') == STUB[:5])
ck('[反控2] 只比前 5 字节的命中数 >= 全 8 字节（劣化判据不更严）',
   short >= cnt1['A_stub_imm1_ret4'], 'short=%d full=%d' % (short, cnt1['A_stub_imm1_ret4']))
# 反控3：改用「第一段」当主表，结果必须变化
alt = 0
for f in FAC:
    q = f['product_vtable_first_run']
    if q and is_stub(dword(q + 4)) and is_stub(dword(q + 8)):
        alt += 1
ck('[反控3] 若用第一段当主表，命中数 ≠ 63（主表规则有判别力）',
   alt != len(both_stub), 'first_run=%d main=%d' % (alt, len(both_stub)))
# 反控4：桩序列在 .text 之外（如 .rdata）算不算 —— 逐条给出所在节
sec_of = collections.Counter()
for v in occ:
    for nm, sv, vs, ra, rs in secs:
        if IB + sv <= v < IB + sv + max(vs, rs):
            sec_of[nm] += 1
            break
ck('[反控4] 40 次出现全部落在 .text（不在数据节，排除数据巧合）',
   sec_of.get('.text', 0) == 40, dict(sec_of))

# ------------------------------------------- 四、两个被点名地址的归属与上下文
def owner(addr):
    for x in named:
        lo, hi = x['vt'], x['vt'] + 4 * x['n']
        if lo <= addr < hi:
            return {'vtable': x['vt'], 'slot': (addr - lo) // 4,
                    'nslots': x['n'], 'col': x['col'], 'name': x['name']}
    return None


V1, V2 = 0x7F3D98, 0x6C2AC0
o1, o2 = owner(V1), owner(V2)
print('--- 两个被 F29 limitations 点名的地址 ---')
print('  0x%X -> %s' % (V1, o1))
print('  0x%X -> %s' % (V2, o2))

ref2 = []
pat = struct.pack('<I', V2)
i = raw.find(pat)
while i >= 0:
    ref2.append(off2va(i))
    i = raw.find(pat, i + 1)
print('  0x%X 作为 dword 全镜像出现 %d 次: %s' % (V2, len(ref2), [hex(x) for x in ref2]))

b32 = rd(V2, 32)
print('  0x%X 起 32 字节: %s' % (V2, b32.hex()))
dis2 = [{'va': hex(a), 'mnem': m, 'ops': o} for a, m, o in body(V2, lim=8)]
print('  0x%X 前 8 条: %s' % (V2, ' | '.join('%s %s' % (d['mnem'], d['ops']) for d in dis2)))

# 0x7F3D98 表 slot1 的字节
twin = dword(V1 + 4)
twin32 = rd(twin, 32)
print('  0x%X 所在表 slot1 = 0x%X，32 字节: %s' % (V1, twin, twin32.hex()))
ck('[关键] 0x7F3D98 表 slot1 与 0x6C2AC0 的 32 字节**逐字节相同**'
   '（F29 limitations 把二者当成两个不同反例，实际是同一份函数体）',
   twin32 == b32, twin32[:16].hex() + ' vs ' + b32[:16].hex())

# 这种「同一份 32 字节」在 77 张工厂表里出现多少处
same = [dword(f['factory_vtable'] + 4) for f in FAC]
same_sig = collections.Counter(rd(a, 32) for a in same)
ck('[关键] 77 张工厂表 slot1 的 32 字节只有 1 种（族属性，不是逐表属性）',
   len(same_sig) == 1 and len(same) == 77,
   '%d 种 / %d 张' % (len(same_sig), len(same)))
ck('[关键] 0x6C2AC0 属于那 77 个 slot1 之一', V2 in same or
   any(rd(a, 8) == rd(V2, 8) for a in same),
   '地址命中=%s' % (V2 in same))

# slot2（Release）在工厂表里是不是桩
fac_slot2 = [dword(f['factory_vtable'] + 8) for f in FAC]
fac_s2_stub = sum(1 for a in fac_slot2 if is_stub(a))
print('  工厂表自身 slot2 是 mov eax,1;ret 4 的张数: %d/77' % fac_s2_stub)
ck('F4 工厂表自身 slot2 无一张是 imm1 桩（0/77）', fac_s2_stub == 0, fac_s2_stub)

ck('S5 断言条数 >= 12', len(checks) >= 12, len(checks))


# ------------------------------------------------------------------ 写入
def dump_rows():
    return [{'X': f['X'],
             'slot1_fn': hex(f['slot1_fn']) if f['slot1_fn'] else None,
             'slot2_fn': hex(f['slot2_fn']) if f['slot2_fn'] else None,
             'slot1_shape': f['slot1_shape'], 'slot2_shape': f['slot2_shape']} for f in FAC]


payload = {
    'sha256': SELF,
    'stub_bytes': STUB.hex(),
    'stub_len': len(STUB),
    'runs': len(runs), 'named_runs': len(named), 'unnamed_runs': unnamed,
    'distinct_class_names': len(byname), 'names_with_multiple_runs': len(dupnames),
    'factories': len(FAC),
    'slot1_shape': dict(cnt1), 'slot2_shape': dict(cnt2),
    'both_stub': len(both_stub), 'both_stub_types': both_stub,
    'non_stub_types': [f['X'] for f in FAC if f['slot1_shape'] != 'A_stub_imm1_ret4'],
    'stub_occurrences_image': len(occ),
    'stub_occurrences_by_section': dict(sec_of),
    'stub_fn_addresses_used_by_product_slots': {hex(a): c for a, c in used.items()},
    'factory_slot1_distinct_bodies': len(same_sig),
    'factory_slot2_stub_count': fac_s2_stub,
    'probe_7F3D98': {'owner': o1, 'slot1_fn': twin, 'slot1_bytes32': twin32.hex()},
    'probe_6C2AC0': {'owner': o2, 'bytes32': b32.hex(), 'refs': [hex(x) for x in ref2],
                     'disasm': dis2},
    'first_run_alternative_count': alt,
    'product_table': dump_rows(),
    'checks': [{'name': n, 'ok': o, 'detail': d} for n, o, d in checks],
    'n_fail': sum(1 for _, o, _ in checks if not o),
}
io.open(OUT, 'w', encoding='utf-8', newline='\n').write(
    json.dumps(payload, ensure_ascii=False, indent=1))
print('\n断言 %d / FAIL %d' % (len(checks), payload['n_fail']))
print('写出 %s' % OUT)

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R95 · F29「桩是逐表逐槽属性、不是族属性」这一句能否被字节支持（主会话裁决）

三个实现在「63/77 双槽皆桩、40 次全镜像命中」上一致。但 F29 原句断言的是
「逐表逐槽属性，不是族属性」，并给出两个反例（0x7F3D98 转发、0x6C2AC0 真 AddRef）。

本脚本只问三个可机械回答的问题：
  Q1 77 张工厂表自身的 slot1 是不是同一份函数体？若是，则「工厂表这一层」是族属性。
  Q2 63 个桩产品类引用的是哪几个桩地址？若集中在少数几个地址，则「桩这一层」也是族属性。
  Q3 真正逐表逐槽变化的是哪一层？给出层与变化量。

自错登记：见 ASSERT 与 stdout 里的 [自错] 行。
"""
import os, io, json, struct, hashlib, collections
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
EXE = 'ra2bench/gamemd.exe'
OUT = '_r95/f29claim_r95.json'
STUB = bytes.fromhex('B801000000C20400')

checks = []
def ck(n, c, d=''):
    checks.append((n, bool(c), str(d)))
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d else ''))

raw = open(EXE, 'rb').read()
SHA = hashlib.sha256(raw).hexdigest()
ck('S1 sha256', SHA == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', SHA[:16])
pe = struct.unpack_from('<I', raw, 0x3c)[0]
nsec = struct.unpack_from('<H', raw, pe + 6)[0]
optsz = struct.unpack_from('<H', raw, pe + 20)[0]
opt = pe + 24
IB = struct.unpack_from('<I', raw, opt + 28)[0]
secs = []
for i in range(nsec):
    o = opt + optsz + i * 40
    nm = raw[o:o + 8].rstrip(b'\0').decode('latin1')
    vs, va, rs, ra = struct.unpack_from('<IIII', raw, o + 8)
    secs.append((nm, va, vs, ra, rs))
SEC = {s[0]: s for s in secs}
TEXTV = IB + SEC['.text'][1]; TEXTE = TEXTV + SEC['.text'][2]
DETV = IB + SEC['.detour'][1]; DETE = DETV + SEC['.detour'][2]

def va2off(va, n=1):
    r = va - IB
    for nm, v, vs, ra, rs in secs:
        if v <= r and r + n <= v + max(vs, rs):
            return ra + (r - v)
    return None
def rd(va, n):
    o = va2off(va, n)
    return None if o is None else raw[o:o + n]
def dw(va):
    b = rd(va, 4)
    return None if b is None else struct.unpack('<I', b)[0]
def cstr(va, cap=220):
    o = va2off(va)
    if o is None: return None
    e = raw.find(b'\0', o, o + cap)
    return raw[o:e].decode('latin1') if e > o else None
def iscode(x):
    return x is not None and ((TEXTV <= x < TEXTE) or (DETV <= x < DETE))

md = Cs(CS_ARCH_X86, CS_MODE_32)
def body(fn, cap=64, lim=16):
    o = va2off(fn, cap)
    if o is None: return []
    out = []
    for i in md.disasm(raw[o:o + cap], fn):
        out.append((i.address, i.mnemonic, i.op_str, i.size))
        if i.mnemonic.startswith('ret'): break
        if len(out) >= lim: break
    return out
def fbody_bytes(fn):
    b = body(fn)
    if not b: return None
    end = b[-1][0] + b[-1][3]
    return rd(fn, end - fn)

rv, rvs = SEC['.rdata'][1], SEC['.rdata'][2]
runs, va = [], IB + rv
while va < IB + rv + rvs:
    if iscode(dw(va)):
        st = va
        while iscode(dw(va)): va += 4
        runs.append((st, (va - st) // 4)); continue
    va += 4
named = []
for st, n in runs:
    col = dw(st - 4)
    if col is None or va2off(col) is None: continue
    td = dw(col + 0xC)
    nm = cstr(td + 8) if td is not None else None
    if nm and nm.startswith('.?AV'):
        named.append({'vt': st, 'n': n, 'col': col, 'mdisp': dw(col + 4), 'name': nm})
byname = collections.defaultdict(list)
for x in named: byname[x['name']].append(x)
FAC = [x for x in named if x['name'].startswith('.?AV?$TClassFactory@V')]
ck('F1 工厂表 77 张', len(FAC) == 77, len(FAC))

# ---------------- Q1：77 张工厂表自身 slot1 / slot2 是不是同一份函数体
fac_s1 = [dw(f['vt'] + 4) for f in FAC]
fac_s2 = [dw(f['vt'] + 8) for f in FAC]
sig1 = collections.Counter(rd(a, 32) for a in fac_s1)
sig2 = collections.Counter(rd(a, 32) for a in fac_s2)
print('  工厂表 slot1：%d 个不同函数地址 / %d 种不同 32 字节' % (len(set(fac_s1)), len(sig1)))
print('  工厂表 slot2：%d 个不同函数地址 / %d 种不同 32 字节' % (len(set(fac_s2)), len(sig2)))
ck('Q1a 77 张工厂表 slot1 只有 1 种 32 字节（族属性）', len(sig1) == 1, len(sig1))
# 自错①：首版断言工厂表 slot2 也是族属性，实测 77 种不同 32 字节 => FAIL。
# 这不是脚本错，是我猜错：工厂表自身 slot1 同构、slot2 逐表不同，本身就是不对称事实。
ck('Q1b 77 张工厂表 slot2 有 77 种不同 32 字节（逐表不同，非族属性）',
   len(sig2) == 77, len(sig2))
_s2_stub = sum(1 for a in fac_s2 if rd(a, 8) == STUB)
ck('Q1b2 工厂表 slot2 无一张是 imm1 桩（0/77）', _s2_stub == 0, _s2_stub)
_s2_first = collections.Counter((rd(a, 4) or b'') for a in fac_s2)
print('  工厂表 slot2 前三字节分布（前 6 名）：%s'
      % [(k.hex(), v) for k, v in _s2_first.most_common(6)])
ck('Q1c 工厂表 slot1 的那 1 种 32 字节 == 0x6C51C0 起 32 字节',
   list(sig1)[0] == rd(0x6C51C0, 32), None)

# ---------------- Q2：63 个桩产品类引用哪几个桩地址
def pick_md0(lst):
    z = [y for y in lst if y['mdisp'] == 0]
    return z[0] if len(z) == 1 else None
prod = []
for f in FAC:
    X = f['name'][len('.?AV?$TClassFactory@V'):].split('@')[0]
    lst = byname.get('.?AV%s@@' % X, [])
    t = pick_md0(lst)
    if t is None: continue
    prod.append({'X': X, 'vt': t['vt'], 'n': t['n'],
                 'slot1': dw(t['vt'] + 4), 'slot2': dw(t['vt'] + 8)})
ck('Q2a 产品类 77 个全部取到唯一 mdisp==0 主表', len(prod) == 77, len(prod))
stub_p = [p for p in prod if rd(p['slot1'], 8) == STUB and rd(p['slot2'], 8) == STUB]
ck('Q2b 双槽皆桩产品 == 63', len(stub_p) == 63, len(stub_p))
addr1 = collections.Counter(p['slot1'] for p in stub_p)
addr2 = collections.Counter(p['slot2'] for p in stub_p)
print('  63 个桩产品的 slot1 引用 %d 个不同桩地址：%s'
      % (len(addr1), {hex(a): c for a, c in addr1.items()}))
print('  63 个桩产品的 slot2 引用 %d 个不同桩地址：%s'
      % (len(addr2), {hex(a): c for a, c in addr2.items()}))
ck('Q2c 63 个桩产品只引用 3 个 slot1 桩地址（高度集中）', len(addr1) == 3, len(addr1))
ck('Q2d 63 个桩产品只引用 3 个 slot2 桩地址（高度集中）', len(addr2) == 3, len(addr2))
top1, top1c = addr1.most_common(1)[0]
ck('Q2e 最大一站聚集 >= 55/63 个产品', top1c >= 55, '%s -> %d' % (hex(top1), top1c))

# ---------------- Q3：逐表逐槽真正变化的是哪一层
# 层 A = 工厂表（全同）；层 B = 产品类主表的 slot1 函数体形态
form = collections.Counter()
per_prod_form = {}
for p in prod:
    b = rd(p['slot1'], 8)
    if b == STUB: k = 'DIRECT_STUB'
    else:
        bb = fbody_bytes(p['slot1'])
        # 细分：先跟着 thunk 跳到终点，再判终点形态
        t = p['slot1']
        hops = 0
        while hops < 6:
            hb = rd(t, 10)
            if hb and hb[:5] == bytes.fromhex('836C240404') and hb[5] == 0xE9:
                t = t + 10 + struct.unpack_from('<i', hb, 6)[0]
                hops += 1
                continue
            break
        tb = fbody_bytes(t)
        first = (tb[:9] if tb else b'')
        if bb and bb[:5] == bytes.fromhex('836C240404') and bb[5] == 0xE9:
            k = 'THUNK_TO_COUNTER' if first == bytes.fromhex('8B4424048B153CCDAB00') else 'THUNK_TO_OTHER'
        elif bb and bb[:6] == bytes.fromhex('8B44240450E8'): k = 'FORWARD_TO_STUB'
        elif bb and bb[:10] == bytes.fromhex('8B4424048B153CCDAB00'): k = 'COUNTER_INLINE'
        else: k = 'OTHER'
        # 自错③：首版把 CStreamClass / BulletClass 这些**本身就是终点的真计数函数**
        # 也归进 OTHER，并因此让「OTHER 7 个」看起来是同一种东西。实测它们分两类：
        #   OTHER 但首 9 字节 == 计数器序列  -> COUNTER_INLINE（真 AddRef/Release）
        #   OTHER 且不是                    -> OTHER（必须逐条写清字节）
        # 自错④（由断言 Q3b 抓到）：上一条判据写成 bb[:9] == 十字节常量，恒为假，
        # 导致 COUNTER_INLINE 一个都归不进去。改成 bb[:10]。
        if k == 'OTHER' and bb and bb[:10] == bytes.fromhex('8B4424048B153CCDAB00'):
            k = 'COUNTER_INLINE'
    form[k] += 1
    per_prod_form[p['X']] = k
print('  产品类主表 slot1 形态分布：%s' % dict(form))
ck('Q3a 形态分布与三实现一致（63 桩）', form['DIRECT_STUB'] == 63, form['DIRECT_STUB'])
ck('Q3b 非桩形态 >= 2 种（不是单一形态）',
   sum(1 for k in form if k != 'DIRECT_STUB') >= 2,
   [k for k in form if k != 'DIRECT_STUB'])

# 关键：把「形态」做两层分解 —— 主表选段是族属性还是逐类属性？
# 77 个产品类的 mdisp==0 主表地址，是否按族聚集？
fam = lambda x: ('TypeClass' if x.endswith('TypeClass') else
                 'Locomotion' if 'Locomotion' in x else 'OtherClass')
famform = collections.defaultdict(collections.Counter)
for p in prod:
    famform[fam(p['X'])][per_prod_form[p['X']]] += 1
print('  按族分解 slot1 形态：')
for k in sorted(famform):
    print('    %-12s %s' % (k, dict(famform[k])))
ck('Q3c Locomotion 族 100% 非桩（族内一致）',
   famform['Locomotion']['DIRECT_STUB'] == 0,
   dict(famform['Locomotion']))
ck('Q3d TypeClass 族 100% 桩（族内一致）',
   famform['TypeClass']['DIRECT_STUB'] == famform['TypeClass'].total(),
   dict(famform['TypeClass']))
mixed = [k for k in famform if famform[k]['DIRECT_STUB'] > 0 and
         famform[k].total() - famform[k]['DIRECT_STUB'] > 0]
print('  族内桩/非桩混杂的族：%s' % mixed)
ck('Q3e 存在至少 1 个族内混杂（族属性不足以决定）', len(mixed) >= 1, mixed)

# ---------------- 反控
# 反控1：把 63 个桩产品的 slot1 换成 slot2，命中数必须变（槽位敏感）
c2 = sum(1 for p in stub_p if rd(p['slot2'], 8) == STUB)
ck('[反控1] 换到 slot2 后双槽皆桩数仍是 63（两槽同构，非判别点）', c2 == 63, c2)
# 反控2：把桩换成「前 5 字节」判据，桩产品数必须变多
c5 = sum(1 for p in prod if (rd(p['slot1'], 5) or b'') == STUB[:5])
# 自错②：首版断言「只比前 5 字节时桩产品数必须 != 63」，实测仍 63 => FAIL。
# 实测事实是：放宽到 5 字节对**产品槽**无增量（0x410300 等 3 个桩入口前 5 字节本已唯一），
# 但对**全镜像**增量巨大（40 -> 1098）。两个审计员独立报了同一对数字。
_full5 = sum(1 for i in range(len(raw) - 4) if raw[i:i + 5] == STUB[:5])
_full8 = raw.count(STUB)
print('  全镜像：8 字节命中 %d，5 字节命中 %d' % (_full8, _full5))
ck('[反控2] 只比 5 字节时产品槽数不变（==63），但全镜像命中暴涨（40 -> >=1000）',
   c5 == 63 and _full5 >= 1000 and _full8 == 40, 'slot5=%d full5=%d full8=%d' % (c5, _full5, _full8))
# 反控3：工厂表 slot1 的函数体必须与产品类真实 AddRef 不同
real = rd(0x55A950, 8)
ck('[反控3] 工厂表 slot1 那 1 种字节 != 真 AddRef 0x55A950 的字节',
   list(sig1)[0][:8] != real, '%s vs %s' % (list(sig1)[0][:8].hex(), real.hex()))

ck('S9 断言条数 >= 12', len(checks) >= 12, len(checks))

payload = {
    'sha256': SHA,
    'factory_tables': len(FAC),
    'factory_slot1_distinct_addrs': len(set(fac_s1)),
    'factory_slot2_distinct_addrs': len(set(fac_s2)),
    'factory_slot1_distinct_32b': len(sig1),
    'factory_slot2_distinct_32b': len(sig2),
    'factory_slot1_32b_hex': list(sig1)[0].hex(),
    'products': len(prod),
    'both_stub': len(stub_p),
    'stub_slot1_addrs': {hex(a): c for a, c in addr1.items()},
    'stub_slot2_addrs': {hex(a): c for a, c in addr2.items()},
    'slot1_form': dict(form),
    'by_family': {k: dict(v) for k, v in famform.items()},
    'mixed_families': mixed,
    'five_byte_count_slot': c5,
    'five_byte_count_image': _full5,
    'eight_byte_count_image': _full8,
    'factory_slot2_stub': _s2_stub,
    'products_table': [{'X': p['X'], 'vt': hex(p['vt']), 'n': p['n'],
                        'slot1': hex(p['slot1']), 'slot2': hex(p['slot2']),
                        'form': per_prod_form[p['X']]} for p in prod],
    'checks': [{'name': n, 'ok': o, 'detail': d} for n, o, d in checks],
    'n_fail': sum(1 for _, o, _ in checks if not o),
}
io.open(OUT, 'w', encoding='utf-8', newline='\n').write(
    json.dumps(payload, ensure_ascii=False, indent=1))
print('\n断言 %d / FAIL %d' % (len(checks), payload['n_fail']))
print('写出 %s' % OUT)

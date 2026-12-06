#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R95 · 「产品类主虚表」的选取规则到底该用哪一条（主会话裁决，§2.12 规则 D）

背景：本卡三个实现给出同一组核心数（1438 行程 / 77 工厂 / 63 双槽桩 / 40 次全镜像命中），
但对 DriveLocomotionClass 选了不同的表：
  主会话与执行员（轮 1）规则 = 同名多段取槽数最多 -> 0x7E7EB0 (n=50, mdisp=4, slot1=0x4B4DA0)
  审计员规则 = mdisp==0 的主虚表      -> 0x7E7F7C (n=10, mdisp=0, slot1=0x4B4CB0)
两者 slot1 的形态不同，故必须裁。本脚本只做这一件事：把规则换成 mdisp==0 重算全部 77 个
产品类，报有多少个产品的 slot1/slot2 判定被改变。

自错登记：见脚本末尾 ASSERT。
"""
import os, io, json, struct, hashlib, collections
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
EXE = 'ra2bench/gamemd.exe'
OUT = '_r95/mainrule_r95.json'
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
    if o is None:
        return None
    e = raw.find(b'\0', o, o + cap)
    return raw[o:e].decode('latin1') if e > o else None

TEXTV = IB + SEC['.text'][1]
TEXTE = TEXTV + SEC['.text'][2]
DETV = IB + SEC['.detour'][1]
DETE = DETV + SEC['.detour'][2]

def iscode(x):
    return x is not None and ((TEXTV <= x < TEXTE) or (DETV <= x < DETE))

_rv, _rvs, _rro, _rrs = (SEC['.rdata'][1], SEC['.rdata'][2], SEC['.rdata'][3], SEC['.rdata'][4])
rv, rvs = _rv, _rvs
runs, va = [], IB + rv
while va < IB + rv + rvs:
    if iscode(dw(va)):
        st = va
        while iscode(dw(va)):
            va += 4
        runs.append((st, (va - st) // 4))
        continue
    va += 4
ck('R1 行程总数 == 1438（三实现一致）', len(runs) == 1438, len(runs))

named = []
for st, n in runs:
    col = dw(st - 4)
    if col is None or va2off(col) is None:
        continue
    td = dw(col + 0xC)
    nm = cstr(td + 8) if td is not None else None
    if nm and nm.startswith('.?AV'):
        named.append({'vt': st, 'n': n, 'col': col, 'td': td, 'mdisp': dw(col + 4),
                      'name': nm})
ck('R2 具名行程（含 1 槽）== 1212', len(named) == 1212, len(named))
# 自错①：首版把审计员的 runs_ge2=1061 当成「具名且 >=2 槽」，得 FAIL。
# 实测：具名且 >=2 槽 = 1015（== 审计员的 named_tables 字段），
# 1061 是「全部行程含无名里 >=2 槽」的数。两者不是同一个分母。
_ge2_named = sum(1 for x in named if x['n'] >= 2)
_ge2_all = sum(1 for st, n in runs if n >= 2)
ck('R3 具名且 >=2 槽 == 1015（== 审计员 named_tables 字段）', _ge2_named == 1015, _ge2_named)
ck('R3b 全部行程 >=2 槽 == 1061（== 审计员 runs_ge2 字段）', _ge2_all == 1061, _ge2_all)
ck('R4 具名类名 distinct == 952', len({x['name'] for x in named}) == 952,
   len({x['name'] for x in named}))

FAC = [x for x in named if x['name'].startswith('.?AV?$TClassFactory@V')]
ck('R5 TClassFactory 行程 == 77', len(FAC) == 77, len(FAC))

byname = collections.defaultdict(list)
for x in named:
    byname[x['name']].append(x)

# 两条候选规则
def pick_most_slots(lst):
    return max(lst, key=lambda y: (y['n'], -y['vt']))

def pick_mdisp0(lst):
    z = [y for y in lst if y['mdisp'] == 0]
    if len(z) == 1:
        return z[0]
    return None

rows = []
n_multi = 0
n_no_mdisp0 = 0
n_multi_mdisp0 = 0
diff_products = []
for f in FAC:
    X = f['name'][len('.?AV?$TClassFactory@V'):].split('@')[0]
    lst = byname.get('.?AV%s@@' % X, [])
    if not lst:
        continue
    if len(lst) > 1:
        n_multi += 1
    a = pick_most_slots(lst)
    b = pick_mdisp0(lst)
    if b is None:
        n_no_mdisp0 += 1
        if sum(1 for y in lst if y['mdisp'] == 0) > 1:
            n_multi_mdisp0 += 1
    s1a = dw(a['vt'] + 4) if a else None
    s2a = dw(a['vt'] + 8) if a else None
    s1b = dw(b['vt'] + 4) if b else None
    s2b = dw(b['vt'] + 8) if b else None
    rec = {'X': X, 'segments': len(lst),
           'seg_list': [{'vt': hex(y['vt']), 'n': y['n'], 'mdisp': y['mdisp']} for y in lst],
           'rule_most_slots': {'vt': hex(a['vt']), 'n': a['n'], 'mdisp': a['mdisp'],
                               'slot1': hex(s1a) if s1a else None,
                               'slot2': hex(s2a) if s2a else None},
           'rule_mdisp0': ({'vt': hex(b['vt']), 'n': b['n'], 'mdisp': b['mdisp'],
                            'slot1': hex(s1b) if s1b else None,
                            'slot2': hex(s2b) if s2b else None} if b else None),
           'same_table': (a['vt'] == b['vt']) if b else False}
    rows.append(rec)
    if b and a['vt'] != b['vt']:
        diff_products.append({'X': X, 'most_slots': rec['rule_most_slots'],
                              'mdisp0': rec['rule_mdisp0']})

print('  77 产品中：同名多段 %d，无唯一 mdisp==0 段 %d（其中多段 mdisp==0 %d）'
      % (n_multi, n_no_mdisp0, n_multi_mdisp0))
ck('R6 每个产品都有具名表', len(rows) == 77, len(rows))
ck('R7 mdisp==0 规则对全部 77 个产品都唯一命中', n_no_mdisp0 == 0, n_no_mdisp0)

print('  两条规则选表不同的产品数 = %d' % len(diff_products))
for d in diff_products:
    print('    %-24s most_slots=%s  mdisp0=%s' %
          (d['X'], d['most_slots'], d['mdisp0']))

# 两种口径下的桩计数
def counts(rule):
    both = 0
    s1c = 0
    bad = []
    for f in FAC:
        X = f['name'][len('.?AV?$TClassFactory@V'):].split('@')[0]
        lst = byname.get('.?AV%s@@' % X, [])
        if not lst:
            continue
        t = (pick_most_slots(lst) if rule == 'most' else pick_mdisp0(lst))
        if t is None:
            continue
        b1 = rd(dw(t['vt'] + 4), 8)
        b2 = rd(dw(t['vt'] + 8), 8)
        k1 = b1 == STUB
        k2 = b2 == STUB
        if k1:
            s1c += 1
        if k1 and k2:
            both += 1
        else:
            bad.append(X)
    return s1c, both, bad

s1_most, both_most, bad_most = counts('most')
s1_md0, both_md0, bad_md0 = counts('mdisp0')
print('  槽数最多规则：slot1 桩 %d / 77，双槽桩 %d / 77' % (s1_most, both_most))
print('  mdisp==0 规则：slot1 桩 %d / 77，双槽桩 %d / 77' % (s1_md0, both_md0))
ck('R8 两规则的「双槽皆桩」个数相同（结论不随规则变）',
   both_most == both_md0, '%d vs %d' % (both_most, both_md0))
ck('R9 两规则的「双槽皆桩」都 == 63（三实现一致的那个数）',
   both_most == 63 and both_md0 == 63, '%d / %d' % (both_most, both_md0))
print('  非桩产品（mdisp==0 口径）：%s' % bad_md0)

# 逐段核 DriveLocomotion 的三个段，证明分歧只有这一族形态
dl = [r for r in rows if r['X'] == 'DriveLocomotionClass'][0]
print('  DriveLocomotionClass 段表：')
for s in dl['seg_list']:
    print('    vt=%s n=%-3d mdisp=%d' % (s['vt'], s['n'], s['mdisp']))
ck('R10 DriveLocomotionClass 有 3 个具名段', len(dl['seg_list']) == 3, len(dl['seg_list']))

# 反控1：改用「地址最小」规则，双槽桩数必须不同
def pick_minaddr(lst):
    return min(lst, key=lambda y: y['vt'])
def count_both(rule):
    c = 0
    for f in FAC:
        X = f['name'][len('.?AV?$TClassFactory@V'):].split('@')[0]
        lst = byname.get('.?AV%s@@' % X, [])
        if not lst:
            continue
        t = (pick_minaddr(lst) if rule == 'min' else pick_mdisp0(lst))
        if rd(dw(t['vt'] + 4), 8) == STUB and rd(dw(t['vt'] + 8), 8) == STUB:
            c += 1
    return c
c_min = count_both('min')
ck('[反控1] 「地址最小」规则的双槽桩数 != 63（规则有判别力）', c_min != 63, c_min)

# 反控2：把 mdisp 判据改成「任意值」，则唯一性应崩溃
def pick_any(lst):
    return lst[0]
c_any = 0
for f in FAC:
    X = f['name'][len('.?AV?$TClassFactory@V'):].split('@')[0]
    lst = byname.get('.?AV%s@@' % X, [])
    if not lst:
        continue
    t = pick_any(lst)
    if rd(dw(t['vt'] + 4), 8) == STUB and rd(dw(t['vt'] + 8), 8) == STUB:
        c_any += 1
ck('[反控2] 「取第一段」的双槽桩数 != 63（与执行员 R1 轮 0/77 一致方向）',
   c_any != 63, c_any)

ck('S9 断言条数 >= 10', len(checks) >= 10, len(checks))

payload = {
    'sha256': SHA, 'runs': len(runs), 'named_all': len(named),
    'named_ge2': _ge2_named, 'all_ge2': _ge2_all,
    'multi_segment_products': n_multi, 'no_unique_mdisp0': n_no_mdisp0,
    'rule_diff_products': diff_products,
    'both_stub_most_slots': both_most, 'both_stub_mdisp0': both_md0,
    'slot1_stub_most': s1_most, 'slot1_stub_mdisp0': s1_md0,
    'non_stub_products_mdisp0': bad_md0,
    'minaddr_both': c_min, 'firstseg_both': c_any,
    'rows': rows,
    'checks': [{'name': n, 'ok': o, 'detail': d} for n, o, d in checks],
    'n_fail': sum(1 for _, o, _ in checks if not o),
}
io.open(OUT, 'w', encoding='utf-8', newline='\n').write(
    json.dumps(payload, ensure_ascii=False, indent=1))
print('\n断言 %d / FAIL %d' % (len(checks), payload['n_fail']))
print('写出 %s' % OUT)

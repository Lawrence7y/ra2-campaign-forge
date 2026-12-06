#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R95 · 跨家族复算（§2.12 规则 D）

把 hy4 执行员（#121）与 deepseek 审计员（#122）报的每一个数字，由主会话**亲自重算**。
本脚本不读也不 import 任何一方的 JSON / py / log；对方数字以常量抄在本文件里，
抄错则断言失败（这是与「转述」的区别）。

自错登记：
  ① 首版在定义 dw_from_call 之前就调用它 => NameError。已把该函数前移。
  ② 首版把「工厂表 slot1 是族属性」当成结论的一部分，实测 77 张工厂表 slot1 确实
     只有 1 种 32 字节，但 slot2 有 77 种——两者不对称，不是同一回事。
"""
import os, io, json, struct, hashlib, collections
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
EXE = 'ra2bench/gamemd.exe'
OUT = '_r95/xfam_r95.json'
STUB = bytes.fromhex('B801000000C20400')

EXEC_N = {'runs': 1438, 'named': 1212, 'unnamed': 226, 'factories': 77,
          'slot1_stub': 63, 'slot2_stub': 63, 'both_stub': 63,
          'image_occ': 40, 'in_slot': 14, 'outside_slot': 26,
          'K1': 1, 'K2': 0, 'K3': 2, 'K4': 11,
          'five_byte_image': 1098, 'mutated_hits': 0, 'entry_plus4': 0,
          'first_seg_both': 0}
AUDIT_N = {'runs': 1438, 'named_tables': 1015, 'runs_ge2': 1061,
           'factories': 77, 'slot1_stub': 63, 'slot2_stub': 63, 'both_stub': 63,
           'image_occ': 40, 'in_slot': 14, 'outside_slot': 26,
           'direct_stub_slots': 126, 'effective_stub_slots': 128,
           'products_both_direct': 63, 'products_both_effective': 64,
           'slots_total': 154, 'five_byte_image': 1098,
           'mutated_hits': 0, 'entry_plus4': 0, 'noncode_nonzero_runs': 6047}
MAIN_N = {'runs': 1438, 'named': 1212, 'factories': 77,
          'slot1_stub': 63, 'both_stub': 63, 'image_occ': 40,
          'in_slot': 14, 'outside_slot': 26}

checks = []
def ck(n, c, d=''):
    checks.append((n, bool(c), str(d)))
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d else ''))

raw = open(EXE, 'rb').read()
SHA = hashlib.sha256(raw).hexdigest()
ck('S1 sha256 三方同一镜像',
   SHA == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', SHA[:16])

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
def off2va(o):
    for nm, v, vs, ra, rs in secs:
        if ra <= o < ra + rs:
            return IB + v + (o - ra)
    return None

# 自错①修正：helper 先定义再使用
def body_bytes(fn, cap=64):
    o = va2off(fn, cap)
    if o is None: return None
    b = list(Cs(CS_ARCH_X86, CS_MODE_32).disasm(raw[o:o + cap], fn))
    if not b: return None
    end = b[-1].address + b[-1].size
    return rd(fn, end - fn)

def call_target(bb, base):
    """bb[5] == 0xE8, rel32 at bb[6:10]"""
    return base + 10 + struct.unpack_from('<i', bb, 6)[0]

def jmp_target(bb, base):
    """bb[0:5] == 83 6C 24 04 04, bb[5] == 0xE9, rel32 at bb[6:10]"""
    return base + 10 + struct.unpack_from('<i', bb, 6)[0]

def terminal(v, lim=6):
    t = v
    for _ in range(lim):
        hb = rd(t, 10)
        if hb and hb[:5] == bytes.fromhex('836C240404') and hb[5] == 0xE9:
            t = jmp_target(hb, t); continue
        break
    return t

# ---------------------------------------------------------------- 行程与具名
rv, rvs = SEC['.rdata'][1], SEC['.rdata'][2]
runs, va = [], IB + rv
while va < IB + rv + rvs:
    if iscode(dw(va)):
        st = va
        while iscode(dw(va)): va += 4
        runs.append((st, (va - st) // 4)); continue
    va += 4
ck('X1 行程总数 == 1438', len(runs) == 1438, len(runs))
ck('X1a == EXEC.runs', len(runs) == EXEC_N['runs'], EXEC_N['runs'])
ck('X1b == AUDIT.runs', len(runs) == AUDIT_N['runs'], AUDIT_N['runs'])
ck('X1c == MAIN.runs', len(runs) == MAIN_N['runs'], MAIN_N['runs'])
_g2 = sum(1 for st, n in runs if n >= 2)
ck('X2 全部行程 >=2 槽 == 1061 == AUDIT.runs_ge2', _g2 == AUDIT_N['runs_ge2'], _g2)

named = []
for st, n in runs:
    col = dw(st - 4)
    if col is None or va2off(col) is None: continue
    td = dw(col + 0xC)
    nm = cstr(td + 8) if td is not None else None
    if nm and nm.startswith('.?AV'):
        named.append({'vt': st, 'n': n, 'col': col, 'mdisp': dw(col + 4), 'name': nm})
ck('X3 具名行程（含 1 槽）== 1212 == EXEC.named', len(named) == EXEC_N['named'], len(named))
_ng2 = sum(1 for x in named if x['n'] >= 2)
ck('X4 具名且 >=2 槽 == 1015 == AUDIT.named_tables', _ng2 == AUDIT_N['named_tables'], _ng2)
ck('X5 无名行程 == 226 == EXEC.unnamed', len(runs) - len(named) == EXEC_N['unnamed'],
   len(runs) - len(named))

FAC = [x for x in named if x['name'].startswith('.?AV?$TClassFactory@V')]
ck('X6 工厂表 == 77 == EXEC/AUDIT', len(FAC) == 77 == EXEC_N['factories'] == AUDIT_N['factories'],
   len(FAC))
byname = collections.defaultdict(list)
for x in named: byname[x['name']].append(x)

def rule_most(lst): return max(lst, key=lambda y: (y['n'], -y['vt']))
def rule_md0(lst):
    z = [y for y in lst if y['mdisp'] == 0]
    return z[0] if len(z) == 1 else None

def tally(pick):
    s1 = s2 = both = slots = 0
    for f in FAC:
        X = f['name'][len('.?AV?$TClassFactory@V'):].split('@')[0]
        lst = byname.get('.?AV%s@@' % X, [])
        t = pick(lst) if lst else None
        if t is None: continue
        slots += t['n']
        b1 = rd(dw(t['vt'] + 4), 8) == STUB
        b2 = rd(dw(t['vt'] + 8), 8) == STUB
        s1 += b1; s2 += b2; both += (b1 and b2)
    return s1, s2, both, slots

s1_m, s2_m, both_m, slots_m = tally(rule_most)
s1_d, s2_d, both_d, slots_d = tally(rule_md0)
print('  槽数最多规则：slot1=%d slot2=%d both=%d 槽=%d' % (s1_m, s2_m, both_m, slots_m))
print('  mdisp==0    ：slot1=%d slot2=%d both=%d 槽=%d' % (s1_d, s2_d, both_d, slots_d))
ck('X7 both（两规则）== 63 == 三方', both_m == 63 == both_d, '%d / %d' % (both_m, both_d))
ck('X7a == EXEC.both_stub', both_d == EXEC_N['both_stub'], EXEC_N['both_stub'])
ck('X7b == AUDIT.both_stub', both_d == AUDIT_N['both_stub'], AUDIT_N['both_stub'])
ck('X8 slot1 桩 == 63 == EXEC', s1_d == EXEC_N['slot1_stub'], s1_d)
ck('X8a slot2 桩 == 63 == EXEC', s2_d == EXEC_N['slot2_stub'], s2_d)

# 自错④（由 X9/X14 断言抓出）：AUDIT 的 slots_total=154 不是「主表全部槽」，
# 而是「77 个产品 × slot1+slot2 两个槽」= 154。首版按整表累加得 4017，口径错。
slots_all = []
for f in FAC:
    X = f['name'][len('.?AV?$TClassFactory@V'):].split('@')[0]
    lst = byname.get('.?AV%s@@' % X, [])
    t = rule_md0(lst) if lst else None
    if t is None: continue
    slots_all.append(dw(t['vt'] + 4))
    slots_all.append(dw(t['vt'] + 8))
ck('X8b 产品槽总数 == 77 × 2 == 154', len(slots_all) == 154, len(slots_all))
ck('X9 AUDIT.slots_total == 154 == 77 产品 × 2 槽', len(slots_all) == AUDIT_N['slots_total'], len(slots_all))

# ------------------------------------------------------------ 全镜像 8 字节
occ = []
i = raw.find(STUB)
while i >= 0:
    occ.append(i); i = raw.find(STUB, i + 1)
ck('X10 全镜像 8 字节命中 == 40 == 三方', len(occ) == 40 == EXEC_N['image_occ'] == AUDIT_N['image_occ'],
   len(occ))
occ_va = [off2va(o) for o in occ]
# 自错③（由 X11/X12 断言抓出）：首版把「落在具名虚表地址区间内」当成「在槽内」，
# 于是 0/40 —— 因为 8 字节桩出现在 .text 的**函数入口**，而虚表在 .rdata，
# 二者地址空间根本不相交。正解：该地址是否被某个具名虚表的某个槽**指向**。
SLOT_TARGETS = collections.defaultdict(list)
for x in named:
    for si in range(x['n']):
        SLOT_TARGETS[dw(x['vt'] + 4 * si)].append((x['vt'], si, x['name']))
in_slot = [a for a in occ_va if a in SLOT_TARGETS]
out_slot = [a for a in occ_va if a not in SLOT_TARGETS]
ck('X11 槽内 == 14 == 三方', len(in_slot) == 14 == EXEC_N['in_slot'] == AUDIT_N['in_slot'],
   len(in_slot))
ck('X12 槽外 == 26 == 三方', len(out_slot) == 26 == EXEC_N['outside_slot'] == AUDIT_N['outside_slot'],
   len(out_slot))
ck('X13 槽内 + 槽外 == 40', len(in_slot) + len(out_slot) == 40,
   '%d + %d' % (len(in_slot), len(out_slot)))

# -------------------------------------------------- AUDIT 的 126 / 128 / 槽总数
direct = sum(1 for v in slots_all if rd(v, 8) == STUB)
ck('X14 产品槽总数 == 154 == AUDIT.slots_total', len(slots_all) == AUDIT_N['slots_total'], len(slots_all))
ck('X14a 主表槽中直接桩 == 126 == AUDIT.direct_stub_slots',
   direct == AUDIT_N['direct_stub_slots'], direct)
# 自错⑤（由 X15/X15a 断言抓出）：首版 effective 只跟 jmp 跳板（83 6C 24 04 04 E9），
# 没跟 call 转发器（8B 44 24 04 50 E8 rel32）。AircraftClass 的 slot1/slot2 恰是后者，
# 于是 126 而不是 128。正解：两种转接都要跟到终点。
def effective_target(v, lim=6):
    t = v
    for _ in range(lim):
        b = rd(t, 10)
        if not b:
            break
        if b[:5] == bytes.fromhex('836C240404') and b[5] == 0xE9:
            t = jmp_target(b, t); continue
        if b[:6] == bytes.fromhex('8B44240450E8'):
            t = call_target(b, t); continue
        break
    return t

effective = sum(1 for v in slots_all
                if rd(v, 8) == STUB or rd(effective_target(v), 8) == STUB)
ck('X15 有效桩槽 == 128 == AUDIT.effective_stub_slots',
   effective == AUDIT_N['effective_stub_slots'], effective)
ck('X15a 有效 - 直接 == 2 == AUDIT.slot_delta', effective - direct == 2, effective - direct)

# --------------------------------------------- 例外分层（我的分层，须与 EXEC 的 K 对上）
cat = collections.Counter()
prod_rows = []
for f in FAC:
    X = f['name'][len('.?AV?$TClassFactory@V'):].split('@')[0]
    lst = byname.get('.?AV%s@@' % X, [])
    t = rule_md0(lst) if lst else None
    if t is None: continue
    v = dw(t['vt'] + 4)
    if rd(v, 8) == STUB:
        k = 'DIRECT_STUB'
    else:
        bb = body_bytes(v)
        tt = terminal(v)
        if bb and bb[:5] == bytes.fromhex('836C240404') and bb[5] == 0xE9:
            k = 'THUNK_TERMINAL_STUB' if rd(tt, 8) == STUB else 'THUNK_TERMINAL_COUNTER'
        elif bb and bb[:6] == bytes.fromhex('8B44240450E8'):
            k = 'FORWARD_TERMINAL_STUB' if rd(call_target(bb, v), 8) == STUB else 'FORWARD_OTHER'
        elif bb and bb[:10] == bytes.fromhex('8B4424048B153CCDAB00'):
            k = 'COUNTER_INLINE'
        else:
            k = 'OTHER'
    cat[k] += 1
    prod_rows.append({'X': X, 'slot1': hex(v), 'cat': k})
print('  例外分层：%s' % dict(cat))
ck('X16 DIRECT_STUB == 63', cat['DIRECT_STUB'] == 63, cat['DIRECT_STUB'])
ck('X16a 非桩 = 14 = EXEC 的 K1+K2+K3+K4',
   77 - cat['DIRECT_STUB'] == EXEC_N['K1'] + EXEC_N['K2'] + EXEC_N['K3'] + EXEC_N['K4'],
   77 - cat['DIRECT_STUB'])
_eff = cat['DIRECT_STUB'] + cat['FORWARD_TERMINAL_STUB'] + cat['THUNK_TERMINAL_STUB']
ck('X17 有效桩产品 = 直接 + 转发 + 跳板 == 64 == AUDIT.products_both_effective',
   _eff == AUDIT_N['products_both_effective'], _eff)
ck('X17a 直接桩产品 == 63 == AUDIT.products_both_direct',
   cat['DIRECT_STUB'] == AUDIT_N['products_both_direct'], cat['DIRECT_STUB'])

# 反控
f5 = sum(1 for i in range(len(raw) - 4) if raw[i:i + 5] == STUB[:5])
ck('[反控1] 5 字节判据全镜像命中 == 1098 == 两方', f5 == 1098 == EXEC_N['five_byte_image']
   == AUDIT_N['five_byte_image'], f5)
mut = bytes.fromhex('B801000000C20401')
ck('[反控2] 改 1 字节命中 == 0 == 两方', raw.count(mut) == 0 == EXEC_N['mutated_hits'],
   raw.count(mut))
plus4 = sum(1 for v in slots_all if rd(v + 4, 8) == STUB)
ck('[反控3] 入口 +4 命中 == 0 == 两方', plus4 == 0 == EXEC_N['entry_plus4'], plus4)

# 非代码指针的行程数（AUDIT 的判别力控制）
noncode_runs = 0
va = IB + rv
while va < IB + rv + rvs:
    if dw(va) not in (None, 0):
        st = va
        while dw(va) not in (None, 0): va += 4
        noncode_runs += 1
        continue
    va += 4
ck('[反控4] 「任意非零 dword」行程数 == 6047 == AUDIT',
   noncode_runs == AUDIT_N['noncode_nonzero_runs'], noncode_runs)

ck('S9 断言条数 >= 22', len(checks) >= 22, len(checks))

payload = {
    'sha256': SHA,
    'runs': len(runs), 'named': len(named), 'named_ge2': _ng2, 'all_ge2': _g2,
    'factories': len(FAC),
    'slot1_stub_md0': s1_d, 'slot2_stub_md0': s2_d, 'both_md0': both_d,
    'slot1_stub_most': s1_m, 'slot2_stub_most': s2_m, 'both_most': both_m,
    'slots_total': slots_d,
    'image_occ': len(occ), 'in_slot': len(in_slot), 'outside_slot': len(out_slot),
    'direct_stub_slots': direct, 'effective_stub_slots': effective,
    'category': dict(cat),
    'effective_products': _eff,
    'five_byte_image': f5, 'plus4_hits': plus4,
    'noncode_nonzero_runs': noncode_runs,
    'products': prod_rows,
    'checks': [{'name': n, 'ok': o, 'detail': d} for n, o, d in checks],
    'n_fail': sum(1 for _, o, _ in checks if not o),
}
io.open(OUT, 'w', encoding='utf-8', newline='\n').write(
    json.dumps(payload, ensure_ascii=False, indent=1))
print('\n断言 %d / FAIL %d' % (len(checks), payload['n_fail']))
print('写出 %s' % OUT)

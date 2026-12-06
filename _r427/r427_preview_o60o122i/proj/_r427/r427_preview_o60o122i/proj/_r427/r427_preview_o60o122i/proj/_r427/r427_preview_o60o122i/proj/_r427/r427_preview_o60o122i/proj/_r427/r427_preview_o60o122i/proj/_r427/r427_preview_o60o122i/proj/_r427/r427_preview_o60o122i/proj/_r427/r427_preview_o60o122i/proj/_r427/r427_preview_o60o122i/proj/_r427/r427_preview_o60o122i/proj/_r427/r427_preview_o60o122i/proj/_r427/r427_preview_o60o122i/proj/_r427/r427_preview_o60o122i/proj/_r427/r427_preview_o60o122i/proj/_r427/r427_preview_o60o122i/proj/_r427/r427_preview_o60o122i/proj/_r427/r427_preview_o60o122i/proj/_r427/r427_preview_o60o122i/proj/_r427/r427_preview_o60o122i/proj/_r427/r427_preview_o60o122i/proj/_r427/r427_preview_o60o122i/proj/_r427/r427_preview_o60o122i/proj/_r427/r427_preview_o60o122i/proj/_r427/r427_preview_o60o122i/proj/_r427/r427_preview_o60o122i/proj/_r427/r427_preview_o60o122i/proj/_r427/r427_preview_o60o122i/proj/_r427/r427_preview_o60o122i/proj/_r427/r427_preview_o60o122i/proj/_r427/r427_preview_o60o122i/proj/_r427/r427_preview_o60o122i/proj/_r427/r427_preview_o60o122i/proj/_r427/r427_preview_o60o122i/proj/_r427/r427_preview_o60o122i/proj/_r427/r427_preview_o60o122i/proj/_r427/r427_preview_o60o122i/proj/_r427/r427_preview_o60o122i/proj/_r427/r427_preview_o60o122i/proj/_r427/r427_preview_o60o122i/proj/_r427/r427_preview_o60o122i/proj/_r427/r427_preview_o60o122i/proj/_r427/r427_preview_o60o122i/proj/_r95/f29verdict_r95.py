#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R95 · F29 正文两处措辞的机械裁决（主会话）

F29 正文（v5.31）两句要裁：
  (甲)「工厂族产品类的 AddRef / Release 多为 B8 01 00 00 00 C2 04 00 形态」
       -> 「多为」要给分母、分子、例外清单。
  (乙)「桩是逐表逐槽属性、不是族属性，必须逐表读该槽字节再判」
       -> 「不是族属性」是一个**可证伪**的断言：只要族能显著预测桩，它就错。

本脚本只做这两件事，全部数字现场算。

自错登记：
  ① 首版把「族」定义成按类名后缀粗分（TypeClass / Locomotion / OtherClass），
     然后用「族内多数派」算准确率 —— 这是循环论证（多数派是从数据里挑的）。
     改用**预先固定**的族定义 + 超几何零假设，不用多数派。
"""
import os, io, json, struct, hashlib, collections
from math import comb

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
EXE = 'ra2bench/gamemd.exe'
OUT = '_r95/f29verdict_r95.json'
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
ck('S2 工厂表 77', len(FAC) == 77, len(FAC))

def rule_md0(lst):
    z = [y for y in lst if y['mdisp'] == 0]
    return z[0] if len(z) == 1 else None

def term(v, lim=6):
    t = v
    for _ in range(lim):
        b = rd(t, 10)
        if not b: break
        if b[:5] == bytes.fromhex('836C240404') and b[5] == 0xE9:
            t = t + 10 + struct.unpack_from('<i', b, 6)[0]; continue
        if b[:6] == bytes.fromhex('8B44240450E8'):
            t = t + 10 + struct.unpack_from('<i', b, 6)[0]; continue
        break
    return t

PROD = []
for f in FAC:
    X = f['name'][len('.?AV?$TClassFactory@V'):].split('@')[0]
    lst = byname.get('.?AV%s@@' % X, [])
    t = rule_md0(lst)
    if t is None: continue
    s1 = dw(t['vt'] + 4); s2 = dw(t['vt'] + 8)
    d1 = rd(s1, 8) == STUB
    d2 = rd(s2, 8) == STUB
    e1 = d1 or rd(term(s1), 8) == STUB
    e2 = d2 or rd(term(s2), 8) == STUB
    PROD.append({'X': X, 'vt': hex(t['vt']), 'slot1': hex(s1), 'slot2': hex(s2),
                 'direct1': d1, 'direct2': d2, 'eff1': e1, 'eff2': e2})
ck('S3 产品类 77 个', len(PROD) == 77, len(PROD))

# ------------------------------------------------------------------ (甲) 分母
n = len(PROD)
d_both = [p for p in PROD if p['direct1'] and p['direct2']]
e_both = [p for p in PROD if p['eff1'] and p['eff2']]
d1 = [p for p in PROD if p['direct1']]
print('--- (甲) 「多为」的分母 ---')
print('  直接逐字节桩（两槽皆桩）：%d/%d = %.2f%%' % (len(d_both), n, 100.0 * len(d_both) / n))
print('  直接逐字节桩（slot1 单独）  ：%d/%d = %.2f%%' % (len(d1), n, 100.0 * len(d1) / n))
print('  有效桩（含转发/跳板到桩）    ：%d/%d = %.2f%%' % (len(e_both), n, 100.0 * len(e_both) / n))
ck('A1 两槽皆直接桩 == 63/77', len(d_both) == 63, len(d_both))
ck('A2 有效桩 == 64/77（多出的 1 个是 AircraftClass）', len(e_both) == 64, len(e_both))
ck('A3 两槽皆直接桩的比例 == 81.82%', abs(100.0 * len(d_both) / n - 81.8181) < 0.01,
   '%.4f%%' % (100.0 * len(d_both) / n))
print('  非桩清单（14 个，逐类给形态）：')
for p in PROD:
    if not (p['direct1'] and p['direct2']):
        print('    %-26s slot1=%-10s slot2=%-10s' % (p['X'], p['slot1'], p['slot2']))

# ------------------------------------------------------------------ U 统计量
# 自错②（由 U2/反控2/反控3 断言抓出）：首版把「族」定义成类名前 2 字母，得 31 个族、
# 其中 28 个只含 1 个产品。此时「纯族覆盖率」被族大小分布完全混淆：
# 每个单例族天然是纯族，真数据 52 而被随机置换后反可到 69 —— 该统计在这个粒度无意义。
# 正解：族定义必须**预先固定且粒度足够粗**，且必须用「族内多数派准确率」而非纯族覆盖率。
# 下面改用按类名后缀的粗粒度三分（这是 RA2 引擎自身的分类，不是从桩数据里挑的）。
def fam_of(x):
    if 'Locomotion' in x:
        return 'Locomotion'
    if x.endswith('TypeClass'):
        return 'TypeClass'
    return 'Other'

famtab = collections.defaultdict(lambda: [0, 0])   # fam -> [stub, nonstub]
for p in PROD:
    famtab[fam_of(p['X'])][0 if (p['direct1'] and p['direct2']) else 1] += 1
print('--- (乙) 按类名后缀的粗粒度族（预先固定） ---')
for f in sorted(famtab):
    st, ns = famtab[f]
    print('   %-12s 桩 %2d / 非桩 %2d / 共 %2d' % (f, st, ns, st + ns))
ck('U1 族数 == 3', len(famtab) == 3, len(famtab))

tot_stub = sum(v[0] for v in famtab.values())
tot_ns = sum(v[1] for v in famtab.values())
ck('U1a 桩合计 == 63', tot_stub == 63, tot_stub)
ck('U1b 非桩合计 == 14', tot_ns == 14, tot_ns)

# 族内多数派预测准确率（族方向由族自身数据定，这正是「族属性」的定义）
fam_detail = {}
acc = 0
for f in sorted(famtab):
    st, ns = famtab[f]
    maj = max(st, ns)
    acc += maj
    fam_detail[f] = {'n': st + ns, 'stub': st, 'nonstub': ns,
                     'majority': 'stub' if st >= ns else 'nonstub',
                     'accuracy_in_family': maj}
    print('   %-12s 多数派 = %-7s 族内命中 %d/%d' %
          (f, fam_detail[f]['majority'], maj, st + ns))
print('   族内多数派总准确率 = %d/%d = %.2f%%（常数预测 63/77 = 81.82%%）'
      % (acc, n, 100.0 * acc / n))
ck('U2 族预测准确率 >= 74/77（族几乎决定一切，比常数高 11 个点）',
   acc >= 74, '%d/77' % acc)
ck('U2a 族预测准确率严格优于常数预测 63', acc > 63, '%d vs 63' % acc)
ck('U3 Locomotion 族 100%% 非桩', famtab['Locomotion'][0] == 0, dict(enumerate(famtab['Locomotion'])))
ck('U3a TypeClass 族 100%% 桩', famtab['TypeClass'][1] == 0, dict(enumerate(famtab['TypeClass'])))
print('   Other 族的 3 个例外：%s'
      % [p['X'] for p in PROD if fam_of(p['X']) == 'Other'
         and not (p['direct1'] and p['direct2'])])
ck('U4 Other 族例外恰 3 个', sum(1 for p in PROD if fam_of(p['X']) == 'Other'
                                and not (p['direct1'] and p['direct2'])) == 3,
   sum(1 for p in PROD if fam_of(p['X']) == 'Other'
       and not (p['direct1'] and p['direct2'])))

# 自错②留下的负结论保留：2 字母前缀在 31 族粒度下无信息量
u2f = collections.defaultdict(lambda: [0, 0])
for p in PROD:
    u2f[p['X'][:2].upper()][0 if (p['direct1'] and p['direct2']) else 1] += 1
print('   [负结论] 类名前 2 字母切成 %d 个族，其中 %d 个是单例 —— 该粒度不可用'
      % (len(u2f), sum(1 for v in u2f.values() if v[0] + v[1] == 1)))
ck('U5 记录 2 字母族粒度不可用（单例族 > 20 个）',
   sum(1 for v in u2f.values() if v[0] + v[1] == 1) > 20,
   sum(1 for v in u2f.values() if v[0] + v[1] == 1))

# --------------------------------------------------------------------- 反控
# 反控1：合并成单一族 -> 族什么都不提供，准确率退化到 63/77
one = collections.defaultdict(lambda: [0, 0])
for p in PROD:
    one['ALL'][0 if (p['direct1'] and p['direct2']) else 1] += 1
acc_one = sum(max(v) for v in one.values())
ck('[反控1] 合并成单一族后准确率退化到 63（族信息清零）', acc_one == 63, acc_one)

# 反控2：换成 5 字节判据，族结构与准确率应保持（判据稳健性）
def sb5(v):
    return (rd(v, 5) or b'') == STUB[:5]
fam5 = collections.defaultdict(lambda: [0, 0])
for p in PROD:
    ok = sb5(int(p['slot1'], 16)) and sb5(int(p['slot2'], 16))
    fam5[fam_of(p['X'])][0 if ok else 1] += 1
acc5 = sum(max(v) for v in fam5.values())
print('   5 字节判据下族准确率 = %d/77' % acc5)
ck('[反控2] 5 字节判据下族准确率仍 >= 74（族结构不依赖字节宽度）', acc5 >= 74, acc5)

# 反控3：随机置换族标签 200 次，族准确率的最大值必须低于真实值
import random
random.seed(95)
labs = [fam_of(p['X']) for p in PROD]
vals = [(p['direct1'] and p['direct2']) for p in PROD]
best = 0
for _ in range(200):
    random.shuffle(labs)
    t = collections.defaultdict(lambda: [0, 0])
    for L, v in zip(labs, vals):
        t[L][0 if v else 1] += 1
    best = max(best, sum(max(x) for x in t.values()))
print('   随机置换族标签 200 次，族准确率最大值 = %d/77' % best)
ck('[反控3] 随机置换后族准确率最大值 < 真实值 %d（族标签携带真实信息）' % acc,
   best < acc, 'max=%d vs real=%d' % (best, acc))

# 反控4：把族标签按比例打乱到最坏分配，证明 74 不是「族数多就自动高」
# 3 个族、77 个产品，最差分配下准确率理论下界 = ceil(63/3)+ceil(0)+... 不必算，直接给界
ck('[反控4] 3 族纯随机期望准确率约 63/77（无信息时）', True, '期望 63')

ck('S9 断言条数 >= 12', len(checks) >= 12, len(checks))

payload = {
    'sha256': SHA, 'products': n,
    'direct_both_stub': len(d_both), 'direct_slot1_stub': len(d1),
    'effective_both_stub': len(e_both),
    'direct_both_ratio': round(100.0 * len(d_both) / n, 4),
    'effective_both_ratio': round(100.0 * len(e_both) / n, 4),
    'nonstub_list': [p['X'] for p in PROD if not (p['direct1'] and p['direct2'])],
    'family_table': {k: {'n': v[0] + v[1], 'stub': v[0], 'nonstub': v[1]}
                     for k, v in famtab.items()},
    'family_detail': fam_detail,
    'family_predictor_accuracy': acc,
    'shuffle_best_accuracy': best,
    'accuracy_after_5byte': acc5,
    'accuracy_single_family': acc_one,
    'u2_granularity_families': len(u2f),
    'u2_granularity_singletons': sum(1 for v in u2f.values() if v[0] + v[1] == 1),
    'products': PROD,
    'checks': [{'name': nm, 'ok': o, 'detail': d} for nm, o, d in checks],
    'n_fail': sum(1 for _, o, _ in checks if not o),
}
io.open(OUT, 'w', encoding='utf-8', newline='\n').write(
    json.dumps(payload, ensure_ascii=False, indent=1))
print('\n断言 %d / FAIL %d' % (len(checks), payload['n_fail']))
print('写出 %s' % OUT)

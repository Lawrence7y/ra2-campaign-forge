# -*- coding: utf-8 -*-
"""R208 第三段 recon：把 Veteran 三向量构造器绑定到 House 具体偏移，并确认容器基类方法身份。
输出：8 个 0x512dc0/0x513190/0x513560 调用点的上下文 + House 构造器 0x5113f0 体内 call 清单
     + 0x410x00 家族体界/ret + 0x7c9cc2 身份。
口径：disasm_lite 64KB 分块 + 逐字节重同步；体 count=1 递归。红线：整段不开 detail=True。"""
import sys, re, json, hashlib, struct
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

md = Cs(CS_ARCH_X86, CS_MODE_32)
S = [x for x in P.SECS if x['name'] == '.text'][0]
TLO = S['lo']; TRAW = P.RAW[S['rawptr']:S['rawptr'] + S['rawsize']]
LIN = {}; cur = 0; rst = 0
while cur < len(TRAW):
    n = min(0x10000, len(TRAW) - cur)
    buf = TRAW[cur:cur + n]; consumed = 0
    for a, sz, mn, op in md.disasm_lite(buf, TLO + cur):
        consumed = a + sz - (TLO + cur); LIN[a] = (sz, mn, op)
    if consumed < n: cur += consumed + 1 if consumed > 0 else 1; rst += 1
    else: cur += n
KS = sorted(LIN); IDX = {a: i for i, a in enumerate(KS)}

def ctx(a, k=3):
    if a not in IDX:
        return [('--', 'not-a-boundary %08x' % a)]
    i = IDX[a]
    return ['%08x %s' % (w, LIN[w][1] + ' ' + LIN[w][2]) for w in KS[max(0, i - k):i + k + 1]]

def lin(a0, a1):
    o = P.r2o(a0); out = []
    while o is not None and a0 < a1:
        b = list(md.disasm(P.RAW[o:o + 16], a0, count=1))
        if not b:
            a0 += 1; o = P.r2o(a0); continue
        i = b[0]
        out.append('%08x  %-22s %s' % (i.address, i.bytes.hex(), i.mnemonic + ' ' + i.op_str))
        a0 += i.size; o = P.r2o(a0)
    return out

def rec(entry, cap=0x1000):
    seen = set(); work = [entry]; ins = {}
    while work:
        a = work.pop()
        while a < entry + cap:
            if a in seen: break
            o = P.r2o(a)
            if o is None: break
            b = list(md.disasm(P.RAW[o:o + 16], a, count=1))
            if not b: break
            i = b[0]; seen.add(a); ins[a] = i; mn = i.mnemonic
            if mn.startswith('ret'): break
            if mn == 'jmp' and re.match(r'^0x[0-9a-f]+$', i.op_str):
                t = int(i.op_str, 16)
                if entry <= t < entry + cap: work.append(t)
                break
            if mn.startswith('j'):
                m = re.match(r'^0x([0-9a-f]+)$', i.op_str)
                if m and entry <= int(m.group(1), 16) < entry + cap: work.append(int(m.group(1), 16))
            a += i.size
    return ins

def calls_of(t):
    s = '0x%x' % t
    return [a for a in KS if LIN[a][1] in ('call', 'jmp') and LIN[a][2] == s]

R = {'sha': hashlib.sha256(P.RAW).hexdigest()}

# 1) 三构造器的全部调用点上下文
CT = [0x512dc0, 0x513190, 0x513560]
R['ctor_sites'] = {}
for c in CT:
    R['ctor_sites']['%x' % c] = {('%08x' % a): ctx(a, 4) for a in calls_of(c)}

# 2) House 构造器 0x5113f0 完整体：call 清单 + 体内对新偏移的写
ins = rec(0x5113f0, 0x800)
ks = sorted(ins)
body = [a for a in ks]
calls = [(a, ins[a].op_str) for a in ks if ins[a].mnemonic == 'call']
writes = [(a, ins[a].op_str) for a in ks if ins[a].mnemonic.startswith('mov') and 'dword ptr [e' in ins[a].op_str and ins[a].op_str.startswith('dword ptr [e')]
R['f_5113f0'] = {'n': len(ins), 'lo': ks[0], 'hi': ins[ks[-1]].address + ins[ks[-1]].size,
                 'rets': [(a, ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')],
                 'calls': [('%08x' % a, o) for a, o in calls],
                 'writes': [('%08x' % a, o) for a, o in writes]}

# 3) 基类方法家族体界
FAM = [0x410230, 0x410320, 0x410380, 0x410800, 0x410960, 0x4109c0, 0x410a60, 0x410b90, 0x410be0, 0x7c9cc2, 0x7eac28, 0x7eac48, 0x7eac68, 0x7eac88, 0x7eaca8, 0x7eacc8]
R['family'] = {}
for f in FAM:
    ins = rec(f, 0x400) if f < 0x400000 or True else {}
    if not ins:
        R['family']['%x' % f] = None; continue
    ks = sorted(ins)
    R['family']['%x' % f] = {'n': len(ins), 'lo': ks[0], 'hi': ins[ks[-1]].address + ins[ks[-1]].size,
                             'rets': [(a, ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')],
                             'callers': [('%08x' % a) for a in calls_of(f)][:20],
                             'ncallers': len(calls_of(f))}

# 4) 0x7eac28 等是否 vftable（看 -4 是否有 COL 指向 TD）
R['vft_check'] = {}
for v in (0x7eac28, 0x7eac48, 0x7eac68, 0x7eac88, 0x7eaca8, 0x7eacc8, 0x7f2ec0, 0x7f2ea4, 0x7f2e9c, 0x7f2e94):
    col = P.dw(v - 4); td = P.dw(col + 0xc) if col else None
    name = P.cstr(P.dw(td)) if td and P.dw(td) else None
    R['vft_check']['%x' % v] = {'col': col and hex(col), 'td': td and hex(td), 'name': name and name.decode('latin1'),
                                'slots': [hex(P.dw(v + 4 * i) or 0) for i in range(8)]}

open(ROOT + '/_r208/x3_recon.json', 'w').write(json.dumps(R, indent=1))
print('sha', R['sha'][:16])
print('=== ctor sites ===')
for k, v in R['ctor_sites'].items():
    print('CTOR', k)
    for a, rows in v.items():
        print('  site', a, '|'.join(rows[-6:]))
print('=== 0x5113f0 ===')
print('n', R['f_5113f0']['n'], hex(R['f_5113f0']['lo']), hex(R['f_5113f0']['hi']), 'rets', R['f_5113f0']['rets'])
for a, o in R['f_5113f0']['calls']: print('  call', a, o)
print('=== family ===')
for k, v in R['family'].items(): print(k, v and ('n=%d [%x,%x) rets=%s ncallers=%d' % (v['n'], v['lo'], v['hi'], v['rets'], v['ncallers'])))
print('=== vft ===')
for k, v in R['vft_check'].items(): print(k, v['col'], v['td'], v['name'], v['slots'])

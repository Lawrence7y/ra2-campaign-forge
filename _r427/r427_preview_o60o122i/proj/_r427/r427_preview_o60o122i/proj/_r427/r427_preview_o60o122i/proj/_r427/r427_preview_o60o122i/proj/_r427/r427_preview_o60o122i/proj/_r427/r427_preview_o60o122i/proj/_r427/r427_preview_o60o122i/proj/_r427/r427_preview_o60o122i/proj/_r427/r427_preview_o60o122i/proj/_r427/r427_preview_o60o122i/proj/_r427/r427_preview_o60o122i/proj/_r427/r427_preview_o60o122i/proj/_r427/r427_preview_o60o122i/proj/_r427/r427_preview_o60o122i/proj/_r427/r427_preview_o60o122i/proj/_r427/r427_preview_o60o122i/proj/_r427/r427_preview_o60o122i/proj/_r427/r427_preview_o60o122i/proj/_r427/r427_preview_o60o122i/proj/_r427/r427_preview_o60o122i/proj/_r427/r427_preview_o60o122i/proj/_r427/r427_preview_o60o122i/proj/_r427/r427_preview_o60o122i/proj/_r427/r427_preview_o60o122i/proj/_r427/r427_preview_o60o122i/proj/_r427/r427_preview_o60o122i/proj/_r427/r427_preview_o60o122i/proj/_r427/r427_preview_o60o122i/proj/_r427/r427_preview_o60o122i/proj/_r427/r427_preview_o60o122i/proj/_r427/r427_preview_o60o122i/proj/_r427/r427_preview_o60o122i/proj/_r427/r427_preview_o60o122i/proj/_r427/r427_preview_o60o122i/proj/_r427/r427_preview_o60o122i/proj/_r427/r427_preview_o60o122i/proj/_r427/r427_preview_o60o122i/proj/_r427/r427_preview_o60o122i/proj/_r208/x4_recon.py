# -*- coding: utf-8 -*-
"""R208 第四段 recon：House 默认值与 Veteran 键落地机制
A) 0x511850 装载器里三个 Veteran 键附近的反汇编（0x511d00-0x511fa0）
B) 0x5122a0-0x512330（0x512dc0 的第二个非本函数调用点上下文）
C) 0x7c9cc2 身份（体 + 前 40 条）
D) 0x5138f0/0x513940/0x513990 全部调用点（证明只有 House ctor 用 VectorClass 版本）
口径同前。"""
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

def calls_of(t):
    s = '0x%x' % t
    return [('%08x' % a) for a in KS if LIN[a][1] in ('call', 'jmp') and LIN[a][2] == s]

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

R = {'sha': hashlib.sha256(P.RAW).hexdigest()}
R['A_loader_veteran'] = lin(0x511d00, 0x511fa0)
R['B_5122a0'] = lin(0x5122a0, 0x512330)
ins = rec(0x7c9cc2, 0x200); ks = sorted(ins)
R['C_7c9cc2'] = {'n': len(ins), 'lo': ks[0], 'hi': ins[ks[-1]].address + ins[ks[-1]].size,
                 'rets': [(a, ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')],
                 'disasm': lin(0x7c9cc2, 0x7c9d66)}
R['D_vecctor_callers'] = {('%x' % t): calls_of(t) for t in (0x5138f0, 0x513940, 0x513990, 0x512dc0, 0x513190, 0x513560)}
# E) House 0x1a4..0x1a8 与 0x14c/0x168/0x184 三容器的全 .text 站点计数
R['E_offsets'] = {}
for off in (0x14c, 0x168, 0x184, 0x1a0, 0x1a4, 0x1a5, 0x1a6, 0x1a7, 0x1a8, 0x160, 0x17c, 0x198):
    pat = re.compile(r'\[e[a-z]{2} \+ 0x%x\]' % off)
    hits = [a for a in KS if pat.search(LIN[a][2])]
    R['E_offsets']['%x' % off] = {'n': len(hits), 'first': [('%08x' % h, LIN[h][1] + ' ' + LIN[h][2]) for h in hits[:6]]}

open(ROOT + '/_r208/x4_recon.json', 'w').write(json.dumps(R, indent=1))
print('sha', R['sha'][:16])
print('=== A loader veteran window ==='); print('\n'.join(R['A_loader_veteran']))
print('=== B 5122a0 ==='); print('\n'.join(R['B_5122a0']))
print('=== C 7c9cc2 ===', R['C_7c9cc2']['n'], hex(R['C_7c9cc2']['lo']), hex(R['C_7c9cc2']['hi']), R['C_7c9cc2']['rets'])
print('\n'.join(R['C_7c9cc2']['disasm'][:40]))
print('=== D ===')
for k, v in R['D_vecctor_callers'].items(): print(k, len(v), v)
print('=== E ===')
for k, v in R['E_offsets'].items(): print(k, v['n'], v['first'][:3])

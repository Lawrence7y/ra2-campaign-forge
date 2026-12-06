# -*- coding: utf-8 -*-
"""R208 第二段 recon：三条主战线的交叉证据
1) 0x512dc0/0x513190/0x513560 到底是不是 VectorClass<T> 构造器（vftable RTTI + 二表比对 + 调用点宿主）
2) Side 家族：0x4756f0 -> 0x6a46d0 -> 0x6a4550 真实链 + 全局 VectorClass 0x8b4120 字段口径
3) 0x7c8d20 是否 strcmp 家族（体界 + 调用点数 + 是否导入）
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
KS = sorted(LIN)

def ctx(a, k=3):
    if a not in LIN:
        return [('--', 'not-an-instruction-boundary %08x' % a)]
    i = KS.index(a)
    return [('%08x' % w, LIN[w][1] + ' ' + LIN[w][2]) for w in KS[max(0, i - k):i + k + 1]]

def lin(a0, a1):
    o = P.r2o(a0); out = []
    while o is not None and a0 < a1:
        b = list(md.disasm(P.RAW[o:o + 16], a0, count=1))
        if not b:
            a0 += 1; o = P.r2o(a0); continue
        i = b[0]
        out.append('%08x  %-24s %s' % (i.address, i.bytes.hex(), i.mnemonic + ' ' + i.op_str))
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

def refs32(t):
    """字节级第二口径：dword 常量 == t 的全部指令（防 op_str 形式差异）"""
    tb = struct.pack('<I', t)
    out = []
    for a in KS:
        sz = LIN[a][0]; o = P.r2o(a)
        blob = P.RAW[o:o + sz]
        for k in range(1, sz - 3):
            if blob[k:k + 4] == tb:
                out.append(a); break
    return out

def rtti_name(vt):
    """COL 指针 = [vt-4]；COL+0xc = TD；TD -> TypeDescriptor name(+0)"""
    col = P.dw(vt - 4)
    if col is None: return None
    td = P.dw(col + 0xc)
    if td is None: return None
    pname = P.dw(td)
    if pname is None: return None
    s = P.cstr(pname, 200)
    return (col, td, s.decode('latin1') if s else None)

R = {'sha': hashlib.sha256(P.RAW).hexdigest(), 'lin': len(KS), 'rst': rst}

# 1) 三构造器 vftable RTTI 与二表
CTORS = [0x512dc0, 0x513190, 0x513560]
R['ctors'] = {}
for c in CTORS:
    ins = rec(c, 0x200)
    ks = sorted(ins)
    vts = []
    for a in ks:
        i = ins[a]
        m = re.search(r'mov dword ptr \[(?:e[a-z]{1,2})(?: \+ (0x[0-9a-f]+))?\], (0x[0-9a-f]+)$', i.op_str)
        if m and i.mnemonic == 'mov' and m.group(1) is None:
            v = int(m.group(2), 16)
            if P.where(v) == '.rdata':
                vts.append((a, v))
    R['ctors']['%x' % c] = {
        'n': len(ins), 'lo': ks[0], 'hi': ins[ks[-1]].address + ins[ks[-1]].size,
        'vts': vts, 'rtti': [rtti_name(v) for _, v in vts],
        'calls': calls_of(c),
    }

# 2) 0x4756f0 全文
R['f_4756f0'] = lin(0x4756f0, 0x475792)
# 3) 全局 0x8b4120 家族
GV = [0x8b4120, 0x8b4124, 0x8b4128, 0x8b412c, 0x8b412d, 0x8b4130, 0x8b4134, 0x8b4138]
R['globals'] = {}
for g in GV:
    R['globals']['%x' % g] = {'op_str': [a for a in KS if '0x%x' % g in LIN[a][2]], 'bytes': refs32(g)}
# 4) 0x7c8d20 身份
ins = rec(0x7c8d20, 0x200)
ks = sorted(ins)
R['f_7c8d20'] = {'n': len(ins), 'lo': ks[0], 'hi': ins[ks[-1]].address + ins[ks[-1]].size,
                 'rets': [(a, ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')],
                 'calls': calls_of(0x7c8d20), 'disasm': lin(0x7c8d20, min(ins[ks[-1]].address + ins[ks[-1]].size, 0x7c8d20 + 0x120))}
# 5) 0x6a4550 分配点 push 立即数（对象尺寸）
R['alloc_site'] = ctx(0x475741)

open(ROOT + '/_r208/x2_recon.json', 'w').write(json.dumps(R, indent=1))
print('sha', R['sha'][:16], 'lin', R['lin'], 'rst', R['rst'])
for k, v in R['ctors'].items():
    print('CTOR', k, 'n=%d span=[%x,%x)' % (v['n'], v['lo'], v['hi']))
    for vt, nm in zip(v['vts'], v['rtti']):
        print('   vt', hex(vt[1]), 'rtti', nm)
    print('   calls', ['%08x' % a for a in v['calls']])
print('--- 4756f0 ---'); print('\n'.join(R['f_4756f0']))
print('--- 7c8d20 ---', R['f_7c8d20']['n'], hex(R['f_7c8d20']['lo']), hex(R['f_7c8d20']['hi']), 'rets', R['f_7c8d20']['rets'], 'calls', len(R['f_7c8d20']['calls']))
print('\n'.join(R['f_7c8d20']['disasm']))
print('--- globals ---')
for g, v in R['globals'].items():
    print(g, 'opst', len(v['op_str']), 'bytes', len(v['bytes']), 'diff', sorted(set(v['op_str']) ^ set(v['bytes'])))
print('--- alloc ctx ---'); print(R['alloc_site'])

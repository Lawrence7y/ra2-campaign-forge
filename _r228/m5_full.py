# -*- coding: utf-8 -*-
"""R228 m5：完整函数体（修 m4 在首个 ret 处截断的自错）+ 槽语义判据"""
import sys, struct, re, collections, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]
IDX={a:k for k,a in enumerate(ADDR)}
# 全部直接 call 目标 (= 已知函数入口候选)
CALLT=set()
for a,sz,mn,ops in INS:
    if mn=='call' and ops.startswith('0x'):
        CALLT.add(int(ops,16))
print("call 目标数 =",len(CALLT))

def pad_after(a,sz):
    o=f2o(a+sz)
    return DATA[o:o+2] in (b'\x90\x90', b'\xcc\xcc', b'\x90\x8b', b'\x90\x56')

def full(a,maxt=260):
    k=IDX.get(a)
    if k is None: return [],'NOT-ALIGNED'
    out=[]
    while k<len(INS) and len(out)<maxt:
        ad,sz,mn,ops=INS[k]
        if out and ad in CALLT and ad!=a:
            return out,'HIT-ENTRY(%08x)'%ad
        out.append((ad,mn,ops,DATA[f2o(ad):f2o(ad)+sz].hex()))
        k+=1
        if mn.startswith('ret'):
            nx=INS[k] if k<len(INS) else None
            if nx is None: return out,'EOF'
            if nx[0] in CALLT and nx[0]!=a: return out,'ENTRY-AFTER-RET(%08x)'%nx[0]
            if pad_after(ad,sz): return out,'PAD-AFTER-RET'
            # 否则落到同一函数的另一条出口路径，继续
    return out,'MAXT'

REG=r'(?:e[a-d]x|e[sd]i|ebp|e[sb]p)'
pat=re.compile(r'\[(%s)\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]'%REG)
def offs(L):
    s=collections.Counter(); w=collections.Counter()
    for ad,mn,op,b in L:
        isw = mn in ('mov','and','or','xor') and ' ptr [' in op and op.split(',')[0].strip().endswith(']')
        for m in pat.finditer(op):
            v=int(m.group(3),16) if m.group(3).lower().startswith('0x') else int(m.group(3))
            v = v if m.group(2)=='+' else -v
            s[(m.group(1),v)]+=1
            if isw: w[(m.group(1),v)]+=1
    return s,w

for tag,vt in (('BASE 0x7ed480',0x7ed480),('DER 0x7ed9bc',0x7ed9bc)):
    print("\n"+"="*24,tag)
    for i in range(7):
        a=dwh(vt+4*i)
        L,why=full(a)
        print("--- slot%d = %08x  insn=%d end=%s"%(i,a,len(L),why))
        for ad,mn,op,b in L: print("    %08x %-8s %-44s %s"%(ad,mn,op,b))
        s,w=offs(L)
        print("    OFF:",sorted(s.items()))
        print("    WRT:",sorted(w.items()))

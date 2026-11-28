# -*- coding: utf-8 -*-
"""R228 m4：两表 14 槽函数体全反汇编 + 偏移集合提取（读/写区分）"""
import sys, struct, re, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(a,maxt=80):
    o=f2o(a); out=[]
    for i in md.disasm(DATA[o:o+320],a):
        out.append((i.address,i.mnemonic,i.op_str,i.bytes.hex()))
        if i.mnemonic.startswith('ret'): break
        if len(out)>=maxt: break
    return out
REG=r'(?:e[a-d]x|e[sd]i|ebp|e[sb]p|ecx)'
pat_off=re.compile(r'\[(%s)\s*([+-])\s*(0x[0-9a-f]+|\d+)\]'%REG)
def offs(lines):
    s=collections.Counter(); w=collections.Counter()
    for ad,mn,op,b in lines:
        isw = mn.startswith('mov') and op.startswith(('dword ptr [','byte ptr [','word ptr [','['))
        for m in pat_off.finditer(op):
            v=int(m.group(3),16) if m.group(3).startswith('0x') else int(m.group(3))
            v = v if m.group(2)=='+' else -v
            s[(m.group(1),v)]+=1
            if isw: w[(m.group(1),v)]+=1
    return s,w
T=[('base',0x7ed480),('der',0x7ed9bc)]
allad=[]
for tag,vt in T:
    print("="*20,tag,"vftable %08x"%vt)
    for i in range(7):
        a=dwh(vt+4*i)
        allad.append(a)
        L=body(a)
        print("--- slot%d = %08x  (%d insn) first-bytes=%s"%(i,a,len(L),L[0][3]))
        for ad,mn,op,b in L: print("    %08x %-8s %-42s %s"%(ad,mn,op,b))
        s,w=offs(L)
        print("    OFFSETS:",sorted(s.items())," WRITES:",sorted(w.items()))
print("\n=== 去重目标 %d 个 ==="%len(set(allad)))

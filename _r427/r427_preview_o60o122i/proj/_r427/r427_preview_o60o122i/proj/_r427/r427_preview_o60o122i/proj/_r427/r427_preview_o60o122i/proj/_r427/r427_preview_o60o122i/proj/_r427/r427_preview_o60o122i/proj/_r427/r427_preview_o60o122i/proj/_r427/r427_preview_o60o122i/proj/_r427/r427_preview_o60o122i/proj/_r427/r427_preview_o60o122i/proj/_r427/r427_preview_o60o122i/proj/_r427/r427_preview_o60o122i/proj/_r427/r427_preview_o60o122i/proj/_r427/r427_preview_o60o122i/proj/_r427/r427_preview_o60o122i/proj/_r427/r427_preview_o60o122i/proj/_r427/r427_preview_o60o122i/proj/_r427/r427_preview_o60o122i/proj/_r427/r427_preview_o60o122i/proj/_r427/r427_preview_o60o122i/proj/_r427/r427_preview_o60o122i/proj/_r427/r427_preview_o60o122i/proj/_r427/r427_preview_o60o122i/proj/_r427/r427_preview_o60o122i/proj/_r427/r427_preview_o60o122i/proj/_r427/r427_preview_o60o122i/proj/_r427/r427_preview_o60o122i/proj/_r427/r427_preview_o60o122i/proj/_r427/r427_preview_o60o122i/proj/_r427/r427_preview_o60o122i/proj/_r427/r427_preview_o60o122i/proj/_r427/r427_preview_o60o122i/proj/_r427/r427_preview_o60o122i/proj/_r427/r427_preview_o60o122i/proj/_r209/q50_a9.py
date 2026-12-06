# -*- coding: utf-8 -*-
"""核验审计 A9：三个拷贝构造器在装载器 0x511850 内的静态调用点数（互斥分支）。"""
import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(entry,cap=0x4000):
    seen=set(); work=[entry]; out={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            o=P.r2o(a)
            if o is None: break
            b=list(md.disasm(P.RAW[o:o+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); out[a]=i; mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j'):
                m=re.match(r'^0x([0-9a-f]+)$',i.op_str)
                if m and entry<=int(m.group(1),16)<entry+cap: work.append(int(m.group(1),16))
            a+=i.size
    return out
L=body(0x511850,0x4000)
for t in (0x513860,0x513740,0x5137d0,0x512bd0,0x512fa0,0x513370,0x512dc0,0x513190,0x513560,0x512d30,0x5134d0,0x513100):
    hits=[hex(a) for a in sorted(L) if L[a].mnemonic=='call' and L[a].op_str=='0x%x'%t]
    print('loader call 0x%-8x -> %d %s'%(t,len(hits),hits))
print()
print('=== 0x511fe3..0x512034 段（cont3 的互斥两分支）===')
o=P.r2o(0x511fe0)
for i in md.disasm(P.RAW[o:o+0x58],0x511fe0): print('  %08x %-16s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))

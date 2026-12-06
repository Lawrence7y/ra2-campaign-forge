# -*- coding: utf-8 -*-
import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(entry,cap=0x2000):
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
L=body(0x511850); ks=sorted(L)
pats=['[esp + 0x28]','[esp + 0x48]','[esp + 0x68]']
for a in ks:
    i=L[a]
    if any(p in i.op_str for p in pats):
        print('%08x %-18s %s %s'%(a,i.bytes.hex(),i.mnemonic,i.op_str))
print('=== 0x512d30 / 0x5134d0 full ===')
for t in (0x512d30,0x5134d0):
    b=body(t)
    for a in sorted(b): print('%08x %-18s %s %s'%(a,b[a].bytes.hex(),b[a].mnemonic,b[a].op_str))
    print('--')

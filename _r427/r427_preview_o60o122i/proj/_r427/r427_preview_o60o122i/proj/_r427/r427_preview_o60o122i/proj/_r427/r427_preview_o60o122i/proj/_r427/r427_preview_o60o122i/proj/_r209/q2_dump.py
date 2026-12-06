# -*- coding: utf-8 -*-
import sys, re, struct
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(entry,cap=0x1000):
    seen=set(); work=[entry]; out=[]
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            o=P.r2o(a)
            if o is None: break
            b=list(md.disasm(P.RAW[o:o+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); out.append(i); mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j'):
                m=re.match(r'^0x([0-9a-f]+)$',i.op_str)
                if m and entry<=int(m.group(1),16)<entry+cap: work.append(int(m.group(1),16))
            a+=i.size
    return sorted(out,key=lambda i:i.address)
for t in [0x512bd0,0x41c8b0,0x5236a0,0x7470d0,0x6a4930,0x6a48a0,0x5116a0]:
    ins=body(t)
    with open(ROOT+'/_r209/q2_%x.asm'%t,'w') as f:
        for i in ins: f.write('%08x  %-24s %s %s\n'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    print('wrote 0x%x %d'%(t,len(ins)))

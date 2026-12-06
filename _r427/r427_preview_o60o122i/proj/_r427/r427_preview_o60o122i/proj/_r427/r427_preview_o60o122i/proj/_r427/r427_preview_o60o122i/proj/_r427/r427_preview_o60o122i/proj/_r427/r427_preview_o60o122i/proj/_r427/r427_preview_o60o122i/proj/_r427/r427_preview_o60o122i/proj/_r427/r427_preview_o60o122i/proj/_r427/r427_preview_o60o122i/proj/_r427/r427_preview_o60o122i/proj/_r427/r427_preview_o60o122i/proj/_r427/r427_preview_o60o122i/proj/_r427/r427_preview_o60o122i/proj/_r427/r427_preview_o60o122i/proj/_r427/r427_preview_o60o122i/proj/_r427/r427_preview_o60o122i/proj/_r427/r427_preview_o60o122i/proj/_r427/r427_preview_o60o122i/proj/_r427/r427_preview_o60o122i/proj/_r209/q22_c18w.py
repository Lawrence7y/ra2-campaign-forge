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
L=body(0x511850)
print('loader insns mentioning 0x18 displacement:')
for a in sorted(L):
    i=L[a]
    if re.search(r'(?:\+|\b)0x18\]',i.op_str) or re.search(r'0x18\s*\]',i.op_str):
        print('  %08x %-18s %s %s'%(a,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print('=== 0x511e30..0x511ec0 (second container prologue) ===')
lo,hi=0x511e30,0x511ec8
o=P.r2o(lo)
for i in md.disasm(P.RAW[o:o+(hi-lo)],lo): print('  %08x %-18s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))

# -*- coding: utf-8 -*-
"""三个 DynamicVectorClass 构造器是否写 +0x18；以及 House 容器 +0x18 (=0x164/0x180/0x19c) 的
函数级读写归属（限定在含容器基址 lea 的函数体内）。"""
import sys, re, json
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(entry,cap=0x3000):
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
for t in (0x512dc0,0x513190,0x513560):
    b=body(t); ks=sorted(b)
    w18=[(hex(a),b[a].op_str) for a in ks if re.match(r'^(?:byte|word|dword) ptr \[esi \+ 0x18\], ',b[a].op_str)]
    fields=sorted({m for a in ks for m in re.findall(r'\[esi \+ 0x([0-9a-f]+)\]',b[a].op_str)},key=lambda x:int(x,16))
    print('0x%x n=%d rets=%s fields=%s write18=%s'%(t,len(b),[(hex(a),b[a].bytes.hex()) for a in ks if b[a].mnemonic.startswith('ret')],fields,w18))
# container +0x18 absolute offsets and their in-function writers
print()
for base,h18 in ((0x14c,0x164),(0x168,0x180),(0x184,0x19c)):
    print('container 0x%x -> +0x18 abs 0x%x'%(base,h18))

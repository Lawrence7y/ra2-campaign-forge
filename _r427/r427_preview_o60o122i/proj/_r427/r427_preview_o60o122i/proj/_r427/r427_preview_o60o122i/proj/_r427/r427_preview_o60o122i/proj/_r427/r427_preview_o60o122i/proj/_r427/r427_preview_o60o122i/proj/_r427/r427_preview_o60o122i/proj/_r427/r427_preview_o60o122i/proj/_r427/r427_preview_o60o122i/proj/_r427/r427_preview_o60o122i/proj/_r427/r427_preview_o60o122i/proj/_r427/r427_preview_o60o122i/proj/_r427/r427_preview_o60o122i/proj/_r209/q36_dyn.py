# -*- coding: utf-8 -*-
"""DynamicVectorClass 三容器对象里 out-of-band 字段：比对 ctor 写的字段集与 loader/其他函数读的字段集，
判定 +0x18 是否为容器结构的一部分（静态保守结论）。"""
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
# loader: which container base registers are used and what +0x18 reads follow
L=body(0x511850); KS=sorted(L)
print('loader 0x14c/0x168/0x184 base lea + adjacent +0x18 accesses:')
for a in KS:
    i=L[a]
    if re.search(r'\+ 0x(14c|168|184)\]',i.op_str):
        print('  %08x %s %s'%(a,i.mnemonic,i.op_str))

# -*- coding: utf-8 -*-
"""容器家族函数内是否读/写容器 +0x18（相对容器基址）。基址寄存器通过 lea reg,[X+0x14c/0x168/0x184] 建立。"""
import sys, re, json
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
FAM=[0x512dc0,0x513190,0x513560,0x5138f0,0x513940,0x513990,0x513860,0x513740,0x5137d0,
     0x512bd0,0x512fa0,0x513370,0x512d30,0x5134d0,0x513100,0x513130,0x512f20,0x5116a0,0x511650,0x511850]
tot=0
for t in FAM:
    b=body(t); ks=sorted(b)
    # container base often reached via this (esi/edi/ecx) directly
    hits=[(hex(a),b[a].mnemonic,b[a].op_str) for a in ks if re.search(r'\[(esi|edi|ebx|ecx|edx|eax) \+ 0x18\]',b[a].op_str)]
    if hits: print('0x%x -> %s'%(t,hits)); tot+=len(hits)
print('family functions with +0x18 access (register-relative):',tot)
print('note: loader 0x511850 hits are the [edi + 0x18] 回填 3 条 + [esp + 0x18] 2 条（栈）')

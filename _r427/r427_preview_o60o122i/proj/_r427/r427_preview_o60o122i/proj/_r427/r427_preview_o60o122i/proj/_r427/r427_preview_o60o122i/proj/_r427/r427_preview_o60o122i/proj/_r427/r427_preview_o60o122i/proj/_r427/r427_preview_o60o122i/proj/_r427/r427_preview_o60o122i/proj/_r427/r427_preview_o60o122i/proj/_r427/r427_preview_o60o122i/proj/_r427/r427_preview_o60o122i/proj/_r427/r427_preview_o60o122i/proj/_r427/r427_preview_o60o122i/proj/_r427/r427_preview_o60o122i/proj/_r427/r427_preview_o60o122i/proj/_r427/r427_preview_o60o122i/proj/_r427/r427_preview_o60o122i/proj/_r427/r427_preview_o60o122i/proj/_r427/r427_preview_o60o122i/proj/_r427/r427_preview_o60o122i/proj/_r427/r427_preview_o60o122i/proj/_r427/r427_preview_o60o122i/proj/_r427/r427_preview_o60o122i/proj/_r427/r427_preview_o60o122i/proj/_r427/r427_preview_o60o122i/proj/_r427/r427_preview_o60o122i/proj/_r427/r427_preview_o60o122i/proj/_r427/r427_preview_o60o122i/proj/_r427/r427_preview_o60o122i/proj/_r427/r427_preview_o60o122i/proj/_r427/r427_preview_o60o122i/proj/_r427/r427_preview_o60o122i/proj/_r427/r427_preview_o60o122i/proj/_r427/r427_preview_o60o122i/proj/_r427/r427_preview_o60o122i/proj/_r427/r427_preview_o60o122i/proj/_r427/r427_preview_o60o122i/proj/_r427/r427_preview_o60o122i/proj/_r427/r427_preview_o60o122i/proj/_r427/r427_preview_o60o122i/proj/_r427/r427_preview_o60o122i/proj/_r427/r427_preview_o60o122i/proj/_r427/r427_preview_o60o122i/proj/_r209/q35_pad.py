# -*- coding: utf-8 -*-
"""判定容器 +0x18 是否有真实语义：枚举所有体内装 TypeList 系容器表（0x7eac08/0x7eac48/0x7eac68/
0x7eac28/0x7eac88/0x7eabe8/0x7eabc8/0x7eab58...）的函数，统计其中对 [reg+0x18] 的读写。"""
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
TABLES={0x7eac08,0x7eac48,0x7eac68,0x7eac28,0x7eac88,0x7eabe8,0x7eabc8}
cands=[0x5113f0,0x511650,0x5116a0,0x511850,0x512bd0,0x512dc0,0x512f20,0x513860,0x513740,0x5137d0,
       0x513190,0x513560,0x5138f0,0x513940,0x513990,0x512fa0,0x513370,0x512d30,0x5134d0,0x513100,0x513130]
for t in cands:
    b=body(t); ks=sorted(b)
    tabs=sorted({int(m,16) for a in ks for m in re.findall(r'(?:dword ptr \[[a-z]+\], |, )(0x7eac[0-9a-f]{2}|0x7eab[0-9a-f]{2})',b[a].op_str)})
    w18=[(hex(a),b[a].op_str) for a in ks if re.match(r'^(?:byte|word|dword) ptr \[[a-z]+ \+ 0x18\], ',b[a].op_str)]
    r18=[(hex(a),b[a].op_str) for a in ks if re.search(r'^[a-z]+, (?:byte|word|dword) ptr \[[a-z]+ \+ 0x18\]$',b[a].op_str)]
    if tabs:
        print('0x%-8x n=%-4d tables=%s w18=%s r18=%s'%(t,len(b),[hex(x) for x in tabs],w18,r18))

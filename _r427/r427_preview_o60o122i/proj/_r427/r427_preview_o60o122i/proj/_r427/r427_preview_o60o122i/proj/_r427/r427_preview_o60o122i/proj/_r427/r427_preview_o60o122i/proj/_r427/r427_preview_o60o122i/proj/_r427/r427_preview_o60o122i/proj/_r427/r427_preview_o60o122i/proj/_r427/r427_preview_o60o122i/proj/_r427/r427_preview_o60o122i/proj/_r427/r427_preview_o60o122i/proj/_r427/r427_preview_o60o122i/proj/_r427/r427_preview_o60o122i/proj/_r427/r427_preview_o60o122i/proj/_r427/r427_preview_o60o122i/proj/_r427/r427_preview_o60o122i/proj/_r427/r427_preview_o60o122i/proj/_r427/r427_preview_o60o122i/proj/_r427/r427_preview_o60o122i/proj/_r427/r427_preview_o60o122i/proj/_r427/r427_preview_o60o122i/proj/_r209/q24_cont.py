# -*- coding: utf-8 -*-
"""函数级判定：凡体内出现 lea reg,[ebx+0x14c/0x168/0x184] 的函数，统计其对该容器
+0x18 的读写（用同一寄存器访问 +0x18）。另测 0x4109c0 / 0x410320 / 0x7258d0 定性。"""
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
for t in (0x4109c0,0x410320,0x7258d0):
    b=body(t); ks=sorted(b)
    rets=[(hex(a),b[a].bytes.hex()) for a in ks if b[a].mnemonic.startswith('ret')]
    print('### 0x%x n=%d span=[0x%x,0x%x) rets=%s'%(t,len(ins:=b),ks[0],b[ks[-1]].address+b[ks[-1]].size,rets))
    for a in ks[:12]: print('   %08x %-16s %s %s'%(a,b[a].bytes.hex(),b[a].mnemonic,b[a].op_str))

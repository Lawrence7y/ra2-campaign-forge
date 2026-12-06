# -*- coding: utf-8 -*-
"""按选定路径精确模拟 esp（含 ret imm），验证三处回填的源槽是否等于临时对象 +0x10/+0x14/+0x18。"""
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
RC={}
def retimm(t):
    if t not in RC:
        b=body(t); r={int(b[a].op_str,16) for a in b if b[a].mnemonic.startswith('ret') and b[a].op_str}
        RC[t]=list(r)[0] if len(r)==1 else 0
    return RC[t]
def run(start,stop,skip_to):
    """walk linearly from start; if address == a key in skip_to, jump there."""
    d=0; a=start; log=[]
    while a<stop:
        o=P.r2o(a)
        b=list(md.disasm(P.RAW[o:o+16],a,count=1))
        if not b: a+=1; continue
        i=b[0]; mn,op=i.mnemonic,i.op_str
        m=re.match(r'^(?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\], ',op)
        m2=re.match(r'^[a-z]{3}, (?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\]$',op)
        if m or m2:
            off=int((m or m2).group(1),16)
            log.append((i.address,d+off,mn,op))
        if mn=='push': d-=4
        elif mn=='pop': d+=4
        elif mn=='add' and op.startswith('esp, '): d+=int(op.split(', ')[1],0)
        elif mn=='sub' and op.startswith('esp, '): d-=int(op.split(', ')[1],0)
        elif mn=='call' and re.match(r'^0x[0-9a-f]+$',op): d+=retimm(int(op,16))
        a+=i.size
        if a in skip_to: a=skip_to[a]
    return log
# cont1 path: 0x511d9b .. 0x511e0f (je 0x511dc0 not taken => fall through from 0x511d9b)
print('=== cont1 0x511d9b..0x511e10 ===')
for a,slot,mn,op in run(0x511d9b,0x511e10,{0x511dbd:0x511dd8}):
    print('  %08x slot=%5d %s %s'%(a,slot,mn,op))
print('=== cont2 0x511e47..0x511f3c (skip je/jl targets to fall-through) ===')
for a,slot,mn,op in run(0x511e47,0x511f3c,{0x511e70:0x511edd,0x511e82:0x511eca,0x511e8e:0x511eb8,0x511e9a:0x511eca,0x511ea2:0x511eca,0x511eb6:0x511eca}):
    print('  %08x slot=%5d %s %s'%(a,slot,mn,op))

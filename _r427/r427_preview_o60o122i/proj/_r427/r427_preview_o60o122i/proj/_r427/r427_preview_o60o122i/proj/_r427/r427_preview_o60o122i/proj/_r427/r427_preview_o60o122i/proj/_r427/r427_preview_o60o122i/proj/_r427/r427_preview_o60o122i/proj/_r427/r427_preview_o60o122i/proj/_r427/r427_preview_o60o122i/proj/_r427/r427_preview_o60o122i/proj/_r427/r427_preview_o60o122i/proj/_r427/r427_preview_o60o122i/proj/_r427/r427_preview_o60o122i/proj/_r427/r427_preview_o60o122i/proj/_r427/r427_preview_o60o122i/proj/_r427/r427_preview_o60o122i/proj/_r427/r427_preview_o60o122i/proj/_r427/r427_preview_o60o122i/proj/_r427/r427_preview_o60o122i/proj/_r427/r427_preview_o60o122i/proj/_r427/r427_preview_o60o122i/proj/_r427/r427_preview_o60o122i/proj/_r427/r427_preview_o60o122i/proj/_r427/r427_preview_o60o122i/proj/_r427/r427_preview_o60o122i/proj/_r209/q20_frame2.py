# -*- coding: utf-8 -*-
"""帧偏移精确化：线性解码 0x511850 loader，跟踪 esp delta，且把每个直接 call 的 ret imm 计入
（ret 4/8 会后弹参数）。用于定容器 +0x10/+0x14/+0x18 的真实来源。"""
import sys, re, json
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
RC={}
def retimm(t):
    if t in RC: return RC[t]
    ins=body(t); ks=sorted(ins)
    r=set()
    for a in ks:
        i=ins[a]
        if i.mnemonic.startswith('ret'):
            r.add(int(i.op_str,16) if i.op_str else 0)
    RC[t]=(list(r)[0] if len(r)==1 else None, sorted(r))
    return RC[t]
lo,hi=0x511850,0x512165
o=P.r2o(lo); raw=P.RAW[o:o+(hi-lo)]
ins=[]; i=0
while i<len(raw):
    b=list(md.disasm(raw[i:i+16],lo+i,count=1))
    if not b: i+=1; continue
    ins.append(b[0]); i+=b[0].size
d=0; rows=[]
for x in ins:
    mn,op=x.mnemonic,x.op_str
    m=re.match(r'^(?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\]',op)
    if m: rows.append((x.address,d,int(m.group(1),16),mn,op))
    if mn=='push': d-=4
    elif mn=='pop': d+=4
    elif mn=='add' and op.startswith('esp, '): d+=int(op.split(', ')[1],0)
    elif mn=='sub' and op.startswith('esp, '): d-=int(op.split(', ')[1],0)
    elif mn=='call':
        if re.match(r'^0x[0-9a-f]+$',op):
            t=int(op,16); imm,allr=retimm(t); d+= (imm or 0)
        else:
            pass
print('ret imm cache for loader calls:')
for a in sorted({int(x.op_str,16) for x in ins if x.mnemonic=='call' and re.match(r'^0x[0-9a-f]+$',x.op_str)}):
    print('  call 0x%x -> ret %s'%(a,retimm(a)))
print('frame accesses eff in [0x300,0x3a0]:')
for a,dd,off,mn,op in rows:
    eff=off-dd
    if 0x300<=eff<=0x3a0:
        print('  %08x d=%5d off=0x%02x eff=0x%03x %-6s %s'%(a,dd,off,eff,mn,op))

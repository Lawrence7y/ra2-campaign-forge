# -*- coding: utf-8 -*-
"""逐条栈指纹：对三处往返块，按模拟 esp 计算每个 esp 相对访问的「绝对槽号」，
再把临时对象三个字段的绝对槽号定为 base+0x10/base+0x14/base+0x18，检查回填源的槽号是否命中。"""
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
def simseg(segs,marks=()):
    d=0; rows=[]; md_={}
    for lo,hi in segs:
        o=P.r2o(lo)
        for i in md.disasm(P.RAW[o:o+(hi-lo)],lo):
            md_[i.address]=d
            mn,op=i.mnemonic,i.op_str
            m=re.match(r'^(?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\], ',op)
            m2=re.match(r'^[a-z]{3}, (?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\]$',op)
            m3=re.match(r'^lea ([a-z]{3}), \[esp \+ 0x([0-9a-f]+)\]$',op)
            if m: rows.append((i.address,'W',d+int(m.group(1),16),op))
            if m2: rows.append((i.address,'R',d+int(m2.group(1),16),op))
            if m3: rows.append((i.address,'L:'+m3.group(1),d+int(m3.group(2),16),op))
            if mn=='push': d-=4
            elif mn=='pop': d+=4
            elif mn=='add' and op.startswith('esp, '): d+=int(op.split(', ')[1],0)
            elif mn=='sub' and op.startswith('esp, '): d-=int(op.split(', ')[1],0)
            elif mn=='call' and re.match(r'^0x[0-9a-f]+$',op): d+=retimm(int(op,16))
    return rows,md_
# cont1: temp lea at 0x511d9f (lea ecx,[esp+0x10]); path falls through 0x511d9b..0x511e0f, no branch taken except skip to 0x511dd8 at 0x511dbd
segs=[(0x511d9b,0x511dc0),(0x511dd8,0x511e10)]
rows,dm=simseg(segs)
base=dm[0x511d9f]+0x10
print('cont1 temp base slot =',base,' (expected fields at %d/%d/%d)'%(base+0x10,base+0x14,base+0x18))
for a,k,s,op in rows:
    print('  %08x %-3s slot=%5d (rel %+d) %s'%(a,k,s,s-base,op))

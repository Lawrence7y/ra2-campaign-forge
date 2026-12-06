# -*- coding: utf-8 -*-
"""相对槽位证明：以「临时对象 lea [esp+X]」为参照，计算其后各栈访问相对临时对象基址的偏移。"""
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
def rel(seg,ref_addr):
    d=0; out=[]
    for lo,hi in seg:
        o=P.r2o(lo)
        for i in md.disasm(P.RAW[o:o+(hi-lo)],lo):
            mn,op=i.mnemonic,i.op_str
            if i.address==ref_addr: d=0
            m=re.match(r'^lea ([a-z]{3}), \[esp \+ 0x([0-9a-f]+)\]$',op)
            if m and i.address==ref_addr:
                out.append((i.address,'REF',int(m.group(2),16),op))
                d=0
            elif m:
                out.append((i.address,'lea',d+int(m.group(2),16),op))
            m2=re.match(r'^(?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\], ',op)
            m3=re.match(r'^[a-z]{3}, (?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)$',op)
            m3=re.match(r'^[a-z]{3}, (?:byte|word|dword) ptr \[esp \+ 0x([0-9a-f]+)\]$',op)
            if m2: out.append((i.address,'store',d+int(m2.group(1),16),op))
            if m3: out.append((i.address,'load',d+int(m3.group(1),16),op))
            if mn=='push': d-=4
            elif mn=='pop': d+=4
            elif mn=='add' and op.startswith('esp, '): d+=int(op.split(', ')[1],0)
            elif mn=='sub' and op.startswith('esp, '): d-=int(op.split(', ')[1],0)
            elif mn=='call' and re.match(r'^0x[0-9a-f]+$',op): d+=retimm(int(op,16))
    return out
# blocks: ref = temp lea ; segments = executed straight ranges on that path
B={
 'cont1 0x14c':(0x511d9f,[(0x511d9b,0x511dd8),(0x511dd8,0x511e20)]),
 'cont2 0x168':(0x511e4b,[(0x511e47,0x511efc),(0x511efc,0x511f60)]),
 'cont3 0x184':(0x511fd7,[(0x511fd3,0x51202d),(0x51202d,0x512095)]),
}
for k,(ref,seg) in B.items():
    out=rel(seg,ref)
    print('===',k,'ref=0x%x'%ref)
    for a,kind,off,op in out:
        if kind in ('REF','store') or (kind=='load' and off>=0x10) or kind=='lea':
            print('   %08x %-5s off_from_temp=%s  %s'%(a,kind,('0x%x'%off) if isinstance(off,int) else off,op))

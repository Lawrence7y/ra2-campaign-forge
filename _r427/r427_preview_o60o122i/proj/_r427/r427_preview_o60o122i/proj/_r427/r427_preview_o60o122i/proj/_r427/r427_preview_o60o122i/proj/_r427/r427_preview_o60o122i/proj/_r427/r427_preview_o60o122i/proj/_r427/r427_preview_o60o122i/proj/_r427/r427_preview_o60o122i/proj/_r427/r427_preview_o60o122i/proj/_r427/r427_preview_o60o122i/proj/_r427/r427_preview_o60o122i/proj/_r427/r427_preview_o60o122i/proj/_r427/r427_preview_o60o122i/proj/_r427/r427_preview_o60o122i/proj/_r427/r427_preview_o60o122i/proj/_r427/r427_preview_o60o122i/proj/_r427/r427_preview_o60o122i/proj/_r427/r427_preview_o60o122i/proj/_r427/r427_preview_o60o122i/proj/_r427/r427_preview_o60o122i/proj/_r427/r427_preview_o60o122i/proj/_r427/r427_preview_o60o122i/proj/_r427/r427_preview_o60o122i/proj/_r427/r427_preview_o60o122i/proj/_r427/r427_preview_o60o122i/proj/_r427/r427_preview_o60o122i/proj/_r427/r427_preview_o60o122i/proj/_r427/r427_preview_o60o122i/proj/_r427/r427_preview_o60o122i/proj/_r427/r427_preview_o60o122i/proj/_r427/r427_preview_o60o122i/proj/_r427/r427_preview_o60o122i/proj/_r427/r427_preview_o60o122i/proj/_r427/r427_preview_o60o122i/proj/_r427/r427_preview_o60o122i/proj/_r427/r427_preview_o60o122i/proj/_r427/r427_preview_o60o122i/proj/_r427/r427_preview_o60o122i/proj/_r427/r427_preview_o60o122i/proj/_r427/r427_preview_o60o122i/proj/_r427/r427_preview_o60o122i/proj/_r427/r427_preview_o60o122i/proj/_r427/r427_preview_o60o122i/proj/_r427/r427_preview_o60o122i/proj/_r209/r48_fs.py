# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def rec(entry,cap=0x1000):
    seen=set(); work=[entry]; ins={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); ins[a]=i; mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j'):
                m=re.match(r'^0x([0-9a-f]+)$',i.op_str)
                if m and entry<=int(m.group(1),16)<entry+cap: work.append(int(m.group(1),16))
            a+=i.size
    return ins
ins=rec(0x511850,0x1000); ks=sorted(ins)
IW={a:k for k,a in enumerate(ks)}
rows=[]
for a in ks:
    if ins[a].mnemonic=='call' and ins[a].op_str=='0x5283d0':
        i=IW[a]
        key=[int(m.group(1),16) for x in ks[max(0,i-6):i] for m in [re.match(r'^0x(8[0-9a-f]{5})$',ins[x].op_str)] if m and ins[x].mnemonic=='push']
        post=[x for x in ks[i+1:i+5] if ins[x].mnemonic.startswith('fst')]
        kind=ins[post[0]].mnemonic if post else None
        off=re.match(r'^(?:qword|dword) ptr \[ebx \+ (0x[0-9a-f]+)\]$',ins[post[0]].op_str) if post else None
        rows.append((P.cstr(key[-1],40).decode('latin1') if key else None,kind,int(off.group(1),16) if off else None,hex(a)))
for r in rows: print(r)
dq=[r for r in rows if r[1]=='fstp' and r[2] is not None]

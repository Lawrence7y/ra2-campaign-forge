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
ins=rec(0x6832c0,0xa00); ks=sorted(ins)
print('== stores to [ebp+0..0x10] in 0x6832c0 ==')
for a in ks:
    o=ins[a].op_str
    if re.match(r'^dword ptr \[ebp( \+ 0x[0-9a-f]{1,2})?\], ',o) and ('0x7e' in o or '0x80' in o):
        print('   0x%x %-26s %s'%(a,ins[a].bytes.hex(),o))
print('== all [ebp] direct stores ==')
for a in ks:
    o=ins[a].op_str
    if o.startswith('dword ptr [ebp], ') or o.startswith('dword ptr [ebp + 0x0],'): print('   0x%x %s'%(a,o))
# vtable 0x7f47d0 slots (TeamType) and check 0x6f2070 presence
def slots(va,limit=40):
    out=[]
    for k in range(limit):
        v=P.dw(va+4*k)
        if v is None or not (0x401000<=v<0x7e1000): break
        out.append(v)
    return out
tt=slots(0x7f47d0)
print('TeamType vtable 0x7f47d0 slots=%d'%len(tt))
for k,v in enumerate(tt): print('   slot[%2d]=0x%x %s'%(k,v,'<-- 0x6f2070' if v==0x6f2070 else ''))

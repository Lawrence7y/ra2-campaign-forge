# -*- coding: utf-8 -*-
import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def rtti(vt):
    col=P.dw(vt-4)
    if not col: return None
    td=P.dw(col+0xc)
    if not td: return None
    nm=P.dw(td+8)
    s=P.cstr(nm) if nm else None
    return s.decode('latin1') if s else None
for vt in (0x7eac08,0x7eac48,0x7eac68,0x7eac28,0x7eac88,0x7eabe8,0x7eabc8,0x7eab58,
           0x7e4db8,0x7e4dd8,0x7eb610,0x7eb6d4,0x7eb5f4,0x7eb5ec,0x7eb5e4,
           0x7e2868,0x7e284c,0x7e2844,0x7e283c,0x7f6218,0x7f61fc,0x7f61f4,0x7f61ec):
    print('vt 0x%08x %-7s %s'%(vt,P.where(vt),rtti(vt)))
S=[x for x in P.SECS if x['name']=='.text'][0]
TLO=S['lo']; T=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
LIN={}; cur=0
while cur<len(T):
    n=min(0x10000,len(T)-cur); cons=0
    for a,sz,mn,op in md.disasm_lite(T[cur:cur+n],TLO+cur):
        cons=a+sz-(TLO+cur); LIN[a]=(sz,mn,op)
    if cons<n: cur+=cons+1 if cons>0 else 1
    else: cur+=n
KS=sorted(LIN)
for t in (0x5116a0,0x511650,0x512d30,0x5134d0,0x513130):
    print('callsite cnt 0x%x = %d'%(t,len([a for a in KS if LIN[a][1] in ('call','jmp') and LIN[a][2]=='0x%x'%t])))
print('slot3 targets from 0x512bd0 family: 0x513100 / 0x513130 bodies:')
for t in (0x513100,0x513130):
    o=P.r2o(t); n=0
    for i in md.disasm(P.RAW[o:o+0x40],t):
        print('   %08x %-16s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); n+=1
        if n>=8: break

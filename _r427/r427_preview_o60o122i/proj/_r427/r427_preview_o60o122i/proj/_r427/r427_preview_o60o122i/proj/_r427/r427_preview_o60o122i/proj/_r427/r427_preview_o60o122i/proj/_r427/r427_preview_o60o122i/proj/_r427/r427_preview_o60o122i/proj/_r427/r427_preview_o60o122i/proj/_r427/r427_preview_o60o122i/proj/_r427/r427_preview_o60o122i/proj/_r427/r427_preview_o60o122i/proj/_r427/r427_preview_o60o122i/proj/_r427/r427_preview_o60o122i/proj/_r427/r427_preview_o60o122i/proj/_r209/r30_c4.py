# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
CALLS=[0x6e0ad1,0x6e0b94,0x6e0cd0,0x6e0d30,0x6e0e20,0x6e0e90,0x6e1e70,0x6e1ed0,0x6e1f30,0x6e2020,0x6e2fd0,0x6e3030,
       0x6e3090,0x6e30f0,0x6e3150,0x6e31b0,0x6e3210,0x6e3270,0x6e32d0,0x6e461b,0x6f09f8,0x6f2093]
print('== follow-up 4 ins after each 0x510ed0 site ==')
for c in CALLS:
    lo=c+5
    txt=[]
    for i in md.disasm(P.RAW[P.r2o(lo):P.r2o(lo)+0x18],lo):
        txt.append('%s %s'%(i.mnemonic,i.op_str))
        if len(txt)>=4: break
    print('   0x%x: %s'%(c,' | '.join(txt)))
# global scan: stores of `dword ptr [reg + 0xc4], reg` count and classification
cur=0; nins=0; rst=0; w=[]
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); nins+=1
        if mn=='mov' and re.match(r'^dword ptr \[e[a-d]x \+ 0xc4\], e(ax|bx|cx|dx|si|di|bp)$',op): w.append((a,op))
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
print('== dword [reg+0xc4] <- reg stores: %d (ins=%d rst=%d) =='%(len(w),nins,rst))
for a,op in w[:60]: print('   0x%x %s'%(a,op))

# -*- coding: utf-8 -*-
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
for v in range(0xa83c98,0xa83cb4,4):
    print('  0xa83c%02x where=%s dw=%s'%(v&0xff,P.where(v),eval('None') if P.r2o(v) is None else hex(P.dw(v))))
# census: all imm32 references to any address in [0xa83c98,0xa83cb0] and to 0xa8b230
TGT=[v for v in range(0xa83c98,0xa83cb4,4)]+[0xa8b230]
hits={t:[] for t in TGT}
cur=0; nins=0; restarts=0
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); nins+=1
        s=op
        for t in TGT:
            if '0x%x'%t in s: hits[t].append((a,mn,s))
    if consumed<n: cur += consumed+1 if consumed>0 else 1; restarts+=1
    else: cur+=n
print('sweep ins=%d restarts=%d'%(nins,restarts))
for t in TGT:
    print('== 0x%x hits=%d'%(t,len(hits[t])))
    for a,m,o in hits[t][:40]: print('    0x%x %-12s %s'%(a,m,o))

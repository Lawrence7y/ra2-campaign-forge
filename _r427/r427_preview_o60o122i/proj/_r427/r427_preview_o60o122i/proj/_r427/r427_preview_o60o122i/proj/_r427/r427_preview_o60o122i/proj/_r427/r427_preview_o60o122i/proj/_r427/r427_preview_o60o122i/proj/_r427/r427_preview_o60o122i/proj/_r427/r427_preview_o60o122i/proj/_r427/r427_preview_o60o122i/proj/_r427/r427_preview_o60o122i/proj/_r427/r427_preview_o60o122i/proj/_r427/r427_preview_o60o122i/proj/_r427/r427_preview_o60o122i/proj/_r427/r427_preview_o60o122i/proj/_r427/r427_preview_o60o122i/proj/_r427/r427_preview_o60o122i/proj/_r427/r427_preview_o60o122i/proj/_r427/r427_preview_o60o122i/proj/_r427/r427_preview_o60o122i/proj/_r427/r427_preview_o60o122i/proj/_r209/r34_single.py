# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
print('== 0x52babe..0x52bc00 ==')
for i in md.disasm(P.RAW[P.r2o(0x52babe):P.r2o(0x52babe)+0x150],0x52babe):
    print('   0x%x %-26s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
cur=0; nins=0; rst=0; cs=[]
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); nins+=1
        if mn in ('call','jmp') and op=='0x6832c0': cs.append((a,mn))
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
print('callers of 0x6832c0: %s (ins=%d rst=%d)'%([(hex(a),m) for a,m in cs],nins,rst))

# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
# 1) broad scan: any store into [reg + 0xc4]
cur=0; nins=0; rst=0; w=[]
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); nins+=1
        if mn in ('mov','and','or') and '+ 0xc4]' in op:
            parts=op.split(',')
            if len(parts)==2 and '+ 0xc4]' in parts[0]: w.append((a,mn,op))
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
print('ins=%d rst=%d  stores to [reg+0xc4]: %d'%(nins,rst,len(w)))
for a,mn,op in w: print('   0x%x %-6s %s'%(a,mn,op))
# 2) 0x528a10 branch to failure path 0x528bc0
print('== branches to 0x528bc0 ==')
for a in range(0x528a10,0x528bd0):
    pass
b=list(md.disasm(P.RAW[P.r2o(0x528a10):P.r2o(0x528a10)+0x1b0],0x528a10))
for i in b:
    if '0x528bc0' in i.op_str: print('   0x%x %-26s %s'%(i.address,i.bytes.hex(),i.op_str))

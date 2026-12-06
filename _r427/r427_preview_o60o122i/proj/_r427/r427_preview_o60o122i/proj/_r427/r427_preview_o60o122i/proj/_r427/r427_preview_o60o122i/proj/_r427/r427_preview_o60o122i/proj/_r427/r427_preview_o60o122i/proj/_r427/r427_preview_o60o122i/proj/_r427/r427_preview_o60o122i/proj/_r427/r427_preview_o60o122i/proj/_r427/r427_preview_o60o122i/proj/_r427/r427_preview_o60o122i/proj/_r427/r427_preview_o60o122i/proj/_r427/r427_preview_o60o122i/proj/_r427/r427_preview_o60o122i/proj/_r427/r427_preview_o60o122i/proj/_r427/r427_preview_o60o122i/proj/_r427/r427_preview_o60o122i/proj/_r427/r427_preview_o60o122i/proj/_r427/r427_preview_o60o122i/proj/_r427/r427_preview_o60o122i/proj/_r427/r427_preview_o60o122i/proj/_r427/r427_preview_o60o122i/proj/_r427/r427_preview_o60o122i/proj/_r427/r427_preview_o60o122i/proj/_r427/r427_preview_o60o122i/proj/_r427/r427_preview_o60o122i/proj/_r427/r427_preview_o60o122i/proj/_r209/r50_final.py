# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
cur=0;nins=0;rst=0
dw=[];byt=[];lea=[]
RX=re.compile(r'^dword ptr \[e(?:ax|bx|cx|dx|si|di|bp) \+ e(?:ax|bx|cx|dx|si|di|bp)\*4 \+ 0x1180\], ')
RY=re.compile(r'^byte ptr \[e(?:ax|bx|cx|dx|si|di|bp) \+ 0x1180\], ')
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); nins+=1
        if mn=='mov' and RX.match(op): dw.append((a,op))
        elif mn=='mov' and RY.match(op): byt.append((a,op))
        elif mn=='lea' and '0x1180]' in op: lea.append((a,op))
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
print('ins=%d rst=%d'%(nins,rst))
print('dword [base+idx*4+0x1180] STORES = %d'%len(dw))
for a,op in dw: print('   0x%x %s'%(a,op))
print('byte [base+0x1180] = %d'%len(byt))
for a,op in byt: print('   0x%x %s'%(a,op))
print('lea ... +0x1180] = %d'%len(lea))
for a,op in lea: print('   0x%x %s'%(a,op))

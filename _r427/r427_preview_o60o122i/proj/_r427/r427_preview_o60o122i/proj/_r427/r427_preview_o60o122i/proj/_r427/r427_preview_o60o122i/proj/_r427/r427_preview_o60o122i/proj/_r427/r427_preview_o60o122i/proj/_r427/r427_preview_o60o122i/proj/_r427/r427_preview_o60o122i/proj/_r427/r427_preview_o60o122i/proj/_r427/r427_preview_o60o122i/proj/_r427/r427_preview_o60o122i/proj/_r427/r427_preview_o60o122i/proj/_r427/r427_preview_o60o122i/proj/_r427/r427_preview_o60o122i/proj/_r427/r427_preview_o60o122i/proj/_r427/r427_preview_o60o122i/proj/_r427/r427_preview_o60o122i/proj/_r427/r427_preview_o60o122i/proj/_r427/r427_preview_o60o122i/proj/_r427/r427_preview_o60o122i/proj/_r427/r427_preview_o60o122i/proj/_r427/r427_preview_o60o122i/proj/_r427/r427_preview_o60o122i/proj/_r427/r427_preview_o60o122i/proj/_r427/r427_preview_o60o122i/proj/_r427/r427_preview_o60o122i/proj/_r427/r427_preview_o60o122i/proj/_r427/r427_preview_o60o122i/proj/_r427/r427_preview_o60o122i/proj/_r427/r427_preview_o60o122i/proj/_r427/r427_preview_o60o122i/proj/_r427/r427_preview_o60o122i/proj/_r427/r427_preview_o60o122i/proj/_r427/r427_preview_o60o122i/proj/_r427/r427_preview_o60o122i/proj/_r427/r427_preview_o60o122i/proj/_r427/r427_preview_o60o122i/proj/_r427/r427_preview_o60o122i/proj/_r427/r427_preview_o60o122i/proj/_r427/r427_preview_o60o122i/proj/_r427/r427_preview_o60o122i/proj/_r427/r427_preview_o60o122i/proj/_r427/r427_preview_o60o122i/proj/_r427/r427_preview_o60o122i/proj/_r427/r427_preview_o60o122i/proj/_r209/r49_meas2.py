# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
cur=0;nins=0;rst=0
d1180=[];b1180=[];w8b=[]
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); nins+=1
        if mn=='mov' and re.match(r'^dword ptr \[e[a-d]x \+ e[a-d]x\*4 \+ 0x1180\], ',op): d1180.append((a,op))
        elif mn=='mov' and re.match(r'^byte ptr \[e[a-d]x \+ 0x1180\], ',op): b1180.append((a,op))
        elif mn=='mov' and re.match(r'^dword ptr \[0x8b41(24|30)\], ',op): w8b.append((a,op))
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
print('ins=%d rst=%d'%(nins,rst))
print('dword [reg+reg*4+0x1180] stores=%d'%len(d1180))
for a,op in d1180: print('   0x%x %s'%(a,op))
print('byte [reg+0x1180] stores=%d'%len(b1180))
for a,op in b1180: print('   0x%x %s'%(a,op))
print('[0x8b4124|0x8b4130] stores=%d'%len(w8b))
for a,op in w8b: print('   0x%x %s'%(a,op))
print('0x8b4124/0x8b4130 read count:')
r=[a for a in range(0,len(TRAW))]

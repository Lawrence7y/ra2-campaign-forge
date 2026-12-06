# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
TAGS={0x6f2070:'house_ptr_cache_getter',0x510ed0:'id2slot',0x510f60:'valid8',0x5113f0:'house_ctor',0x510fb0:'name2id',0x510e10:'id2name'}
cur=0; hits={t:[] for t in TAGS}; nins=0; rst=0
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); nins+=1
        for t in TAGS:
            if '0x%x'%t in op: hits[t].append((a,mn,op))
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
print('ins=%d rst=%d'%(nins,rst))
for t in TAGS:
    h=hits[t]; calls=[x for x in h if x[1] in ('call','jmp')]
    print('== 0x%x %s hits=%d call/jmp=%d'%(t,TAGS[t],len(h),len(calls)))
    for a,mn,op in h[:40]: print('    0x%x %-8s %s'%(a,mn,op))

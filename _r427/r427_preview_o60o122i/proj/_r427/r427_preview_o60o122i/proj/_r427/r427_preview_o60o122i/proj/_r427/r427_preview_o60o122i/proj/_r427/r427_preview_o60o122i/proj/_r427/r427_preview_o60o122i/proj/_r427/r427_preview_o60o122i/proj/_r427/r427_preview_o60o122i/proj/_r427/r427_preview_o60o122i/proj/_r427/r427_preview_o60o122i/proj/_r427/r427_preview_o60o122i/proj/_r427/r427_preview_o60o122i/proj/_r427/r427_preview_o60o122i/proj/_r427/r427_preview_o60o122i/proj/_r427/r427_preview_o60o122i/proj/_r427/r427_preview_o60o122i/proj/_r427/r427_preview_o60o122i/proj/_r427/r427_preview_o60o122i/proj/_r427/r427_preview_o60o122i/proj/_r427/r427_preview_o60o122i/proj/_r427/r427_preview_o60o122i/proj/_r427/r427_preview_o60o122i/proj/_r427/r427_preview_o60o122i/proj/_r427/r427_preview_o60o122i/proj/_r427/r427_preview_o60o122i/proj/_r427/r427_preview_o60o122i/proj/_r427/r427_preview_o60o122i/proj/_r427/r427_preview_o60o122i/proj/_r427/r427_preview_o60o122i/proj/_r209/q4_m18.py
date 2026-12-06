# -*- coding: utf-8 -*-
import sys, re, struct, json
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]
TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
LIN={}; cur=0; rst=0
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; cons=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        cons=a+sz-(TLO+cur); LIN[a]=(sz,mn,op)
    if cons<n: cur+=cons+1 if cons>0 else 1; rst+=1
    else: cur+=n
KS=sorted(LIN)
C=[0x14c,0x168,0x184]
targets=[(b+o,'%x_%x'%(b,o)) for b in C for o in (0x10,0x14,0x18,0x1c)]
hits={}
for a in KS:
    mn,op=LIN[a][1],LIN[a][2]
    for av,nm in targets:
        if ('+ 0x%x]'%av) in op: hits.setdefault(nm,[]).append((a,mn,op))
for b in C:
    for o in (0x10,0x14,0x18,0x1c):
        nm='%x_%x'%(b,o); lst=hits.get(nm,[])
        print('== %s abs+0x%x  n=%d'%(nm,b+o,len(lst)))
        for a,mn,op in lst[:14]: print('   %08x %s %s'%(a,mn,op))
print('=== 0xa83c98 家族 ===')
for va in range(0xa83c90,0xa83cb4,4):
    v=P.dw(va); print('  [0x%x]=0x%08x %s'%(va,v,P.where(v)))

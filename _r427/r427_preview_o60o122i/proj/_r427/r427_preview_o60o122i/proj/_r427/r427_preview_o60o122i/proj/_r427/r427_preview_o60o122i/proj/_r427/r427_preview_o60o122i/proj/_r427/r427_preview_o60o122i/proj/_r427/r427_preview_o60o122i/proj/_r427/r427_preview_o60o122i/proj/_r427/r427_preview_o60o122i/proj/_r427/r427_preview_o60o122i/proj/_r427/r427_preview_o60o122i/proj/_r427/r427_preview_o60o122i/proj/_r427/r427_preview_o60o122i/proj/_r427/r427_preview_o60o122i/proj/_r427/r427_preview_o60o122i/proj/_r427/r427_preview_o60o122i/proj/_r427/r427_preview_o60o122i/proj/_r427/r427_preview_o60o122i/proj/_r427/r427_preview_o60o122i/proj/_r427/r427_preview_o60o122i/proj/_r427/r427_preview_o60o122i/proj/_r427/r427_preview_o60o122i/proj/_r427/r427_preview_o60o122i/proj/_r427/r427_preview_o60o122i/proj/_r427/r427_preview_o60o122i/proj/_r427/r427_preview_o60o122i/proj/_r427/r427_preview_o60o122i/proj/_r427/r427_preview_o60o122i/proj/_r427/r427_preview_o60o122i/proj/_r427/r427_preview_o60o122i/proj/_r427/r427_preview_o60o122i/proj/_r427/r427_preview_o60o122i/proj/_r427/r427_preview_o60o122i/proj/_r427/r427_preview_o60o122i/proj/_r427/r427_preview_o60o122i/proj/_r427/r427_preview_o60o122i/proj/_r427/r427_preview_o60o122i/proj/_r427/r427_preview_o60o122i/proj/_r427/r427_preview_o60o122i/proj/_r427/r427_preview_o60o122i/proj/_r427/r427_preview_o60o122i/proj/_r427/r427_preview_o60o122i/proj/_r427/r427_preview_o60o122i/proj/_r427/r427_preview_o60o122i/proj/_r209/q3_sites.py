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
def calls_of(t):
    s='0x%x'%t
    return [a for a in KS if LIN[a][1] in ('call','jmp') and LIN[a][2]==s]
def ctx(a,back=8,fwd=6):
    i=KS.index(a)
    out=[]
    for j in range(max(0,i-back),min(len(KS),i+fwd+1)):
        x=KS[j]; out.append('%s%08x %s %s'%('>>' if x==a else '  ',x,LIN[x][1],LIN[x][2]))
    return out
# byte-level e8 rel32 2nd channel
def e8_targets():
    hits={}
    for off in range(len(TRAW)-5):
        if TRAW[off]==0xe8:
            src=TLO+off
            rel=struct.unpack_from('<i',TRAW,off+1)[0]
            hits.setdefault(src+5+rel,[]).append(src)
    return hits
H=e8_targets()
res={}
for t in [0x512bd0,0x512fa0,0x513370,0x512dc0,0x513190,0x513560,0x5116a0,0x4109c0,0x410320,0x7258d0,0x7c8b3d]:
    res['%x'%t]={'disasm_lite':calls_of(t),'e8':H.get(t,[])}
print(json.dumps({k:{'d':[hex(x) for x in v['disasm_lite']],'e8':[hex(x) for x in v['e8']]} for k,v in res.items()},indent=1))
print('=== ctx of call sites 512bd0 ===')
for a in res['512bd0']['disasm_lite']: print('\n'.join(ctx(a)))
print('=== ctx 512fa0 ===')
for a in res['512fa0']['disasm_lite']: print('\n'.join(ctx(a)))
print('=== ctx 513370 ===')
for a in res['513370']['disasm_lite']: print('\n'.join(ctx(a)))

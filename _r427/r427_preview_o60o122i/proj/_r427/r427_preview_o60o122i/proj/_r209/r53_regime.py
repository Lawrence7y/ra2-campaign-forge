# -*- coding: utf-8 -*-
"""四口径站点计数不变性：目标 call/ref 计数是否随扫描口径变化"""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]
TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
CALLT=[0x5113f0,0x5117d0,0x510ed0,0x510f60,0x68c030,0x5138f0,0x513940,0x513990,0x6f2070,0x511850]
IMMT=[0xa83c98,0xa83c9c,0xa83ca0,0xa83ca4,0xa83ca5,0xa83ca8,0xa83cac,0xa8b230,0x8b4124,0x8b4130]
def run(mode,bs):
    call={t:0 for t in CALLT}; imm={t:0 for t in IMMT}; n=0; rst=0; cur=0
    def feed(a,mn,op):
        nonlocal n
        n+=1
        if mn in ('call','jmp') and re.match(r'^0x[0-9a-f]+$',op):
            v=int(op,16)
            if v in call: call[v]+=1
        for t in IMMT:
            if '0x%x'%t in op: imm[t]+=1
    if mode=='single':
        while cur<len(TRAW):
            got=0; last=None
            for a,sz,mn,op in md.disasm_lite(TRAW[cur:],TLO+cur):
                feed(a,mn,op); got+=1; last=a+sz
            if got==0 or last is None: cur+=1; rst+=1
            else:
                nxt=last-TLO
                if nxt>=len(TRAW): break
                cur = nxt if nxt>cur else cur+1
                if nxt==cur-1 or nxt<=cur: rst+=1
    else:
        while cur<len(TRAW):
            L=min(bs,len(TRAW)-cur); buf=TRAW[cur:cur+L]; consumed=0
            for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
                consumed=a+sz-(TLO+cur); feed(a,mn,op)
            if consumed<L: cur+=consumed+1 if consumed>0 else 1; rst+=1
            else: cur+=L
    return n,rst,call,imm
res={}
for mode,bs in (('single',0),('block',0x4000),('block',0x10000),('block',0x100000)):
    n,rst,c,im=run(mode,bs); res[(mode,bs)]=(n,rst,c,im)
    print('%-12s bs=%6d ins=%d rst=%d'%((mode,bs,n,rst)))
base=res[('single',0)]
allsame=all(r[2]==base[2] and r[3]==base[3] for r in res.values())
print('call/imm counts identical across 4 regimes:',allsame)
for t in CALLT: print('   call 0x%x: %s'%(t,[res[k][2][t] for k in res]))
for t in IMMT: print('   imm  0x%x: %s'%(t,[res[k][3][t] for k in res]))

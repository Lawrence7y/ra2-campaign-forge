# -*- coding: utf-8 -*-
import sys,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
D=json.load(open('_r209/n13_final.json'))
from collections import Counter
cl=Counter(r['kind'] for r in D['loader']); cw=Counter(r['kind'] for r in D['writer'])
print('loader kinds',dict(cl),'sum',sum(cl.values()))
print('writer kinds',dict(cw),'sum',sum(cw.values()))
print('pair match:',all(cl[k]==cw[k] for k in cl))
# reader/writer full bodies and rets
for t in (0x5295f0,0x5276d0,0x528a10,0x475540,0x529560,0x5275c0,0x528660,0x475610):
    ins=list(md.disasm(P.RAW[P.r2o(t):P.r2o(t)+0x600],t))
    rts=[(hex(i.address),i.bytes.hex()) for i in ins if i.mnemonic.startswith('ret')][:6]
    n=0
    for k,i in enumerate(ins):
        n+=1
        if i.mnemonic.startswith('ret'):
            nx=ins[k+1] if k+1<len(ins) else None
            if nx is None or nx.mnemonic in ('nop','int3'): break
    print('  0x%x ins=%d rets=%s'%(t,n,rts))

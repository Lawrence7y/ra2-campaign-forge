# -*- coding: utf-8 -*-
"""修正 r31 的窗口起点非指令边界自错：先用全段重同步建边界表，再查前驱 valid8。"""
import sys,re,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
ins={}; cur=0; rst=0
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); ins[a]=(sz,mn,op)
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
ks=sorted(ins); print('ins=%d rst=%d'%(len(ks),rst))
ID=[0x6e0ad1,0x6e0b94,0x6e0cd0,0x6e0d30,0x6e0e20,0x6e0e90,0x6e1e70,0x6e1ed0,0x6e1f30,0x6e2020,0x6e2fd0,
    0x6e3030,0x6e3090,0x6e30f0,0x6e3150,0x6e31b0,0x6e3210,0x6e3270,0x6e32d0,0x6e461b,0x6f09f8]
V8=[a for a in ks if ins[a][1]=='call' and ins[a][2]=='0x510f60']
print('valid8 sites=%d'%len(V8))
pair=0; miss=[]
for c in ID:
    i=bisect.bisect_left(ks,c)-1
    # 向前最多 12 条指令内找 valid8
    found=None
    for k in range(i,max(i-12,-1),-1):
        if ks[k] in V8: found=ks[k]; break
        if ins[ks[k]][1].startswith('ret'): break
    if found and c-found<=0x20: pair+=1
    else: miss.append((c,hex(found) if found else None))
print('id2slot=%d  paired-with-valid8(<=0x20B,真实边界)=%d  miss=%s'%(len(ID),pair,miss))
# 每个 site 前一条真实指令（判 jcc 结构）
print('== preceding 3 real instructions per id2slot site ==')
for c in ID:
    i=bisect.bisect_left(ks,c)-1
    seq=[]
    for k in range(i,max(i-4,-1),-1): seq.append('0x%x:%s %s'%(ks[k],ins[ks[k]][1],ins[ks[k]][2]))
    print('   0x%x <- %s'%(c,' | '.join(seq)))

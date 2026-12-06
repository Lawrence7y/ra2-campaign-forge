# -*- coding: utf-8 -*-
"""全 .text 三种扫描口径对照：A=单遍整段+坏字节+1重同步（无块边界伪影）
   B=64KB 分块（块尾截断即视作重同步）C=64KB 分块但块尾不足则回退到上一条完整指令边界"""
import sys,re,hashlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]
TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
print('sha=%s textB=%d'%(hashlib.sha256(P.RAW).hexdigest(),len(TRAW)))
# A: 单遍整段
n=0; rst=0; cur=0; firstlast=None
while cur<len(TRAW):
    got=0; last=None
    for a,sz,mn,op in md.disasm_lite(TRAW[cur:],TLO+cur):
        n+=1; got+=1; last=a+sz
    if got==0 or last is None:
        cur+=1; rst+=1
    else:
        nxt=last-TLO
        if nxt>=len(TRAW): break
        if nxt==cur: cur+=1; rst+=1
        else: cur=nxt
print('A(single-pass, resync+1): ins=%d restarts=%d'%(n,rst))
# B: 64KB 分块、块尾截断即 +1
def sweepB(bs=0x10000):
    n=0; rst=0; cur=0
    while cur<len(TRAW):
        L=min(bs,len(TRAW)-cur); buf=TRAW[cur:cur+L]; consumed=0
        for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
            consumed=a+sz-(TLO+cur); n+=1
        if consumed<L: cur+=consumed+1 if consumed>0 else 1; rst+=1
        else: cur+=L
    return n,rst
for bs in (0x10000,0x4000,0x100000):
    print('B(bs=0x%x): ins=%d restarts=%d'%((bs,)+sweepB(bs)))

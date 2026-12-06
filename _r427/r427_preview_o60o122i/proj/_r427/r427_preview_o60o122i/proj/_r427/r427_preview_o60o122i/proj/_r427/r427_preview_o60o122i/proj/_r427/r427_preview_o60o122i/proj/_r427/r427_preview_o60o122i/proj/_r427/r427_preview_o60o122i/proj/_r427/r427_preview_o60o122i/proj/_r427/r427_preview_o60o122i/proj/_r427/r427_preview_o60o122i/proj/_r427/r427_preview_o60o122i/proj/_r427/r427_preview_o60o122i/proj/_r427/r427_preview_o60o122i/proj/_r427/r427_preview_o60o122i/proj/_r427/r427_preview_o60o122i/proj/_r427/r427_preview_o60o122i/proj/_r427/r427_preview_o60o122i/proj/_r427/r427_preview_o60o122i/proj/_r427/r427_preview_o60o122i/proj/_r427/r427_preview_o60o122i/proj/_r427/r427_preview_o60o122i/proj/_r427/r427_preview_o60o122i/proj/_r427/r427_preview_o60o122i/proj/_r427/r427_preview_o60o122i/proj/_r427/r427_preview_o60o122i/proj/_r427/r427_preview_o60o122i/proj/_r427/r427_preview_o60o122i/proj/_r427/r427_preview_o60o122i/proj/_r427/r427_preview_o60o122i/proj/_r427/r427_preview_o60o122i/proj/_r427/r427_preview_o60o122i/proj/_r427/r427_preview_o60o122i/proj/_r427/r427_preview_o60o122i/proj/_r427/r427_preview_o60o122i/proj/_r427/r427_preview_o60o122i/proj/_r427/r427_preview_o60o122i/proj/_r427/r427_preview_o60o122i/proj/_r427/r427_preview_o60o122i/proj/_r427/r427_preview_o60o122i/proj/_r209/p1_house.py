# -*- coding: utf-8 -*-
"""③ 全局 House 数组 0xa83c9c/0xa83ca8 容量语义 + 0x889f64 缓冲引用 + call 0x410a60/0x410b90/0x475540/0x475610 计数。
全 .text disasm_lite 64KB 分块扫描。"""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
TXT=[s for s in P.SECS if s['name']=='.text'][0]
TARG=[0xa83c9c,0xa83ca8,0x889f64,0x510f60]
CALLS=[0x410a60,0x410b90,0x475540,0x475610]
hits={t:[] for t in TARG}; calls={t:[] for t in CALLS}
lo=TXT['lo']; end=lo+TXT['vsize']
cur=lo; nb=0
while cur<end:
    n=min(0x10000,end-cur)
    buf=P.RAW[P.r2o(cur):P.r2o(cur)+n]
    for a,sz,mn,op in md.disasm_lite(buf,cur):
        nb+=1
        if '0x' in op:
            for t in TARG:
                if ('0x%x'%t)==op.split()[-1] or ('0x%x'%t) in op:
                    hits[t].append((a,mn,op))
            if mn=='call':
                for t in CALLS:
                    if op=='0x%x'%t: calls[t].append(a)
    cur+=n
print('scanned ins=%d span=[0x%x,0x%x)'%(nb,lo,end))
for t in TARG:
    h=hits[t]; print('='*8,'REF 0x%x hits=%d'%(t,len(h)))
    for a,mn,op in h[:25]: print('  %04x %-8s %s'%(a,mn,op))
for t in CALLS:
    c=calls[t]; print('='*8,'CALL 0x%x count=%d  first20=%s'%(t,len(c),[hex(x) for x in c[:20]]))

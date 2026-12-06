# -*- coding: utf-8 -*-
"""R208 m35：+0xee / +0xf0 word 字段的读写站点（全 .text）+ +0x6cc 在 0x7b0000-0x7c4000 的读点
正控：0x7be677 mov ax,word[esi+0xee] 与 0x7be697 mov ax,word[esi+0xf0] 必须命中
反控：假偏移 +0xeee word 扫必须 0 命中
"""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']; T0=T['lo']; T1=T['hi_file']
def scan(pats,lo,hi):
    res={k:[] for k in pats}
    off=lo
    while off<hi:
        term=min(hi,off+0x10000)
        for (a,sz,mn,op) in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(term)],off):
            for k in pats:
                if k in op: res[k].append((a,mn,op))
        off=term
    return res
R=scan(['+ 0xee]','+ 0xf0]','+ 0xeee]'],T0,T1)
for k in ('+ 0xee]','+ 0xf0]','+ 0xeee]'):
    print('== %s n=%d'%(k,len(R[k])))
    for a,mn,op in R[k]: print('   %08x %-8s %s'%(a,mn,op))
R2=scan(['+ 0x6cc]'],0x7b0000,0x7c4000)
print('== +0x6cc in [0x7b0000,0x7c4000) n=%d'%len(R2['+ 0x6cc]']))
for a,mn,op in R2['+ 0x6cc]']: print('   %08x %-8s %s'%(a,mn,op))

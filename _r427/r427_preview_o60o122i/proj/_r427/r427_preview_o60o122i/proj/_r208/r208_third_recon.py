# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']; T0=T['lo']; T1=T['hi_file']
# 全段 lite 扫描
INS=[]
off=T0
while off<T1:
    term=min(T1,off+0x10000)
    for (a,sz,mn,op) in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(term)],off):
        INS.append((a,sz,mn,op))
    off=term
print('INS',len(INS))
IDX={i[0]:k for k,i in enumerate(INS)}
TGT=set()
for (a,sz,mn,op) in INS:
    if mn in ('call','jmp') and re.match(r'^0x[0-9a-f]+$',op.strip()):
        v=int(op.strip(),16)
        if v and P.where(v)=='.text': TGT.add(v)
def body(a,cap=4000):
    o=P.r2o(a); out=[]
    for i in md.disasm(P.RAW[o:o+cap*8],a):
        out.append(i)
        if i.mnemonic.startswith('ret'):
            k=len(out)
            if k<len(INS) and (INS[k][2]=='nop' or INS[k][2]=='int3' or INS[k][0] in TGT or INS[k][2].startswith('ret')): break
    return out
def show(name,a,cap=400):
    b=body(a,cap)
    print('\n=== %s @%x : %d insn, end=%x ==='%(name,a,len(b),b[-1].address+b[-1].size))
    for i in b: print('  %x  %-8s %s'%(i.address,i.mnemonic,i.op_str))
    return b
def callers(t):
    return [(a,mn,op) for (a,sz,mn,op) in INS if mn=='call' and op.strip()=='0x%x'%t]
# ④ 0x763610
show('0x763610',0x763610)
print('callers 0x763610:',[(hex(a)) for a,mn,op in callers(0x763610)])
# ② 0x4e20 / 0xbb8 站点
for imm in (0x4e20,0xbb8):
    sites=[(a,mn,op) for (a,sz,mn,op) in INS if mn in ('push',) and op.strip()=='0x%x'%imm]
    print('\npush 0x%x sites=%d'%(imm,len(sites)), [(hex(a)) for a,mn,op in sites][:20])

# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']; T0=T['lo']; T1=T['hi_file']
print('fmt 0x847f44 =',P.cstr(0x847f44),'| 0x847f3c =',P.cstr(0x847f3c),'| 0xb72654 sec',P.where(0xb72654))
INS=[]; off=T0
while off<T1:
    term=min(T1,off+0x10000)
    for (a,sz,mn,op) in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(term)],off): INS.append((a,sz,mn,op))
    off=term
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
def show(n,a,lo=None,hi=None):
    if lo is None: bl=body(a)
    else: bl=list(md.disasm(P.RAW[P.r2o(lo):P.r2o(hi)],lo))
    print('\n=== %s @%x : %d insn, span [%x,%x) ==='%(n,a,len(bl),bl[0].address,bl[-1].address+bl[-1].size))
    for i in bl: print('  %x  %-8s %s'%(i.address,i.mnemonic,i.op_str))
    return bl
# A: 0x6f141a 上下文（+0xf5 写入者调用 0x763610 的 arg）
b=body(0x6f1090)
for k,i in enumerate(b):
    if i.address==0x6f141a:
        for j in range(max(0,k-14),min(len(b),k+4)):
            print('  [ctx] %x  %-8s %s'%(b[j].address,b[j].mnemonic,b[j].op_str))
# B: 两个 host 内的 0xbb8 站点上下文
for host,lo,hi in (('0x752290',0x752290,0x75233e),('0x752ad0',0x752ad0,0x752b33)):
    bl=list(md.disasm(P.RAW[P.r2o(lo):P.r2o(hi)],lo))
    print('\n=== host %s : %d insn span [%x,%x) ==='%(host,len(bl),bl[0].address,bl[-1].address+bl[-1].size))
    for i in bl: print('  %x  %-8s %s'%(i.address,i.mnemonic,i.op_str))
# C: 0x46ee09 宿主（0x4e20 唯一 push）
print('\n--- 0x4e20 site 0x46ee09 context (backtrack to entry) ---')
for (a,sz,mn,op) in INS:
    pass
o=P.r2o(0x46e000)
bl=list(md.disasm(P.RAW[o:P.r2o(0x46e000)+0x1200],0x46e000))
ctx=[i for i in bl if 0x46eda0<=i.address<=0x46ee40]
for i in ctx: print('  %x  %-8s %s'%(i.address,i.mnemonic,i.op_str))

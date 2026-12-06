# -*- coding: utf-8 -*-
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T0=P.B['.text']['lo']; T1=P.B['.text']['hi_file']
INS=[]; off=T0
while off<T1:
    term=min(T1,off+0x10000)
    for t in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(term)],off): INS.append(t)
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
            nx=out[-1] if False else None
            # 用 out 列表边界判断，见自错 E1
            if len(out)>=cap: break
            nxt=None
            o2=P.r2o(i.address+i.size)
            ds=list(md.disasm(P.RAW[o2:o2+16],i.address+i.size))
            nxt=ds[0] if ds else None
            if nxt is None or nxt.mnemonic in ('nop','int3') or nxt.address in TGT or nxt.mnemonic.startswith('ret'): break
    return out
b=body(0x406ce1)
print('0x406ce1 body=%d span [%x,%x)'%(len(b),b[0].address,b[-1].address+b[-1].size))
# 0x720590 body + 所有 push imm
b2=body(0x720590)
print('\n0x720590 body=%d span [%x,%x)'%(len(b2),b2[0].address,b2[-1].address+b2[-1].size))
for i in b2:
    if i.mnemonic=='push' and re.match(r'^0x[0-9a-f]+$',i.op_str):
        print('  push %s @%x'%(i.op_str,i.address))
print('  calls:',[ (hex(i.address),i.op_str) for i in b2 if i.mnemonic=='call'])
# 0x763690
b3=body(0x763690)
print('\n0x763690 body=%d'%len(b3))
for i in b3: print('  %x  %-8s %s'%(i.address,i.mnemonic,i.op_str))
# 0x407860 args at two hosts
print('\n--- 0x407860 direct calls (all) ---')
cl=[(a) for (a,sz,mn,op) in INS if mn=='call' and op.strip()=='0x407860']
print([hex(x) for x in cl])
for x in cl:
    k=IDX[x]
    for j in range(k-6,k+2):
        print('   %x  %-8s %s'%(INS[j][0],INS[j][2],INS[j][3]))
    print('   ---')

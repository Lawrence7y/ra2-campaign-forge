# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
for a in (0x84667c,0x846688,0x817244,0x842fac,0x847f3c,0x847f44):
    print('cstr %x = %r sec=%s'%(a,P.cstr(a),P.where(a)))
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('\n--- 0x6f1410..0x6f1470 linear ---')
for i in md.disasm(P.RAW[P.r2o(0x6f1410):P.r2o(0x6f1470)],0x6f1410):
    print('  %x  %-8s %s   | %s'%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print('\n--- callers of 0x752290 / 0x752ad0 / 0x406ce1 ---')
T0=P.B['.text']['lo']; T1=P.B['.text']['hi_file']
INS=[]; off=T0
while off<T1:
    term=min(T1,off+0x10000)
    for t in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(term)],off): INS.append(t)
    off=term
for tgt in (0x752290,0x752ad0,0x406ce1,0x407b40,0x407b50,0x4071f0):
    cl=[a for (a,sz,mn,op) in INS if mn in('call','jmp') and op.strip()=='0x%x'%tgt]
    print('tgt %x callers %d:'%(tgt,len(cl)),[hex(x) for x in cl][:12])
print('\n--- site 0x6f141a / 0x6f1420 region w/ insn stream from 0x6f1090 ---')
b=[]; o=P.r2o(0x6f1090)
for i in md.disasm(P.RAW[o:o+0x3000],0x6f1090):
    b.append(i)
    if i.address>0x6f1470: break
for i in b:
    if 0x6f1410<=i.address<=0x6f1470: print('  %x  %-8s %s'%(i.address,i.mnemonic,i.op_str))

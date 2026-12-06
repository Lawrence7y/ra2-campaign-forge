# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('--- 0x7635d0..0x763618 bytes ---',P.RAW[P.r2o(0x7635d0):P.r2o(0x763618)].hex())
print('\n--- callers of 0x763610 with context (lite) ---')
T0=P.B['.text']['lo']; T1=P.B['.text']['hi_file']
INS=[]; off=T0
while off<T1:
    t=min(T1,off+0x10000)
    for x in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(t)],off): INS.append(x)
    off=t
IDX={i[0]:k for k,i in enumerate(INS)}
for site in (0x6dd4b6,0x6dd4fe,0x6dd535,0x6f1420,0x6f1453,0x6f17ef,0x6f1808):
    k=IDX.get(site)
    if k is None: print('%#x NOT IN STREAM'%site); continue
    print('\n site %#x:'%site)
    for j in range(k-7,k+3):
        print('   %x  %-9s %s'%(INS[j][0],INS[j][2],INS[j][3]))
print('\n--- callers of 0x528a10 with preceding pushes ---')
for site in [i[0] for i in INS if i[2]=='call' and i[3].strip()=='0x528a10'][:6]:
    k=IDX[site]; print('\n site %#x:'%site)
    for j in range(k-9,k+2): print('   %x  %-9s %s'%(INS[j][0],INS[j][2],INS[j][3]))
print('\n--- 0x7c990e / 0x7c97d3 identities ---')
for a in (0x7c990e,0x7c97d3,0x7c8e17,0x7c91d0):
    b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+0x90],a))
    print('\n %#x (%d+ insn):'%(a,len(b)))
    for i in b[:14]: print('   %x  %-9s %s'%(i.address,i.mnemonic,i.op_str))
    print('    ret bytes near:', P.RAW[P.r2o(a):P.r2o(a)+0x90].hex()[:80])

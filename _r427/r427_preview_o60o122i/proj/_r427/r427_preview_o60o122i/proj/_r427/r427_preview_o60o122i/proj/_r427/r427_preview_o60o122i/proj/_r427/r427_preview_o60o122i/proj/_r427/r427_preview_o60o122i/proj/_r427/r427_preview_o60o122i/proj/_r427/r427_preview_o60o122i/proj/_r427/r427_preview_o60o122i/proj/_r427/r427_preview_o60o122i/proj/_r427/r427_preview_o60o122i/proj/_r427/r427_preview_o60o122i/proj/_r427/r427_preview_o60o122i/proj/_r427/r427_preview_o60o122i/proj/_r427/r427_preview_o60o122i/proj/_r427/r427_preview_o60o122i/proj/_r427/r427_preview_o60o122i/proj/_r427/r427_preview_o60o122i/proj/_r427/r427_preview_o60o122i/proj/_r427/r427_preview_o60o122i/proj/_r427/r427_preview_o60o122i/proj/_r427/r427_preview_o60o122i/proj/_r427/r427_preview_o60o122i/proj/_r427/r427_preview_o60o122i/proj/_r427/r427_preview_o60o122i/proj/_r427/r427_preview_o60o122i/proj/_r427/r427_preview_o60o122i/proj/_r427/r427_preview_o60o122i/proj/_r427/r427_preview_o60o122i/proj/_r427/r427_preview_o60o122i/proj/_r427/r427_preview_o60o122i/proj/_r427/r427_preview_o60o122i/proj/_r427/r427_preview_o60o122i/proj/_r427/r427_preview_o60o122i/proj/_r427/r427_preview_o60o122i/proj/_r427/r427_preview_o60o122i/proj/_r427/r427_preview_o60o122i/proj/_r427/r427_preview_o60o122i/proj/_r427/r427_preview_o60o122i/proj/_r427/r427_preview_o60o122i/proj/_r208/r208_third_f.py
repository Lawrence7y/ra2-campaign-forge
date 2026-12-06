# -*- coding: utf-8 -*-
import sys,re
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
k=IDX[0x72071f]
print('lite around 0x72071f:')
for j in range(k-8,k+12):
    print('   %x  %-8s %s'%(INS[j][0],INS[j][2],INS[j][3]))
print()
# 所有 call 到 0x407860 的 lite 站点
cl=[a for (a,sz,mn,op) in INS if mn=='call' and op.strip()=='0x407860']
print('lite call 0x407860:',[hex(x) for x in cl])
# 所有 'call 0x720480' 站点
print('lite call 0x720480:',[hex(a) for (a,sz,mn,op) in INS if mn=='call' and op.strip()=='0x720480'])
# 校验 0x72072b 处的原始字节
o=P.r2o(0x72072b); print('bytes @0x72072b:',P.RAW[o:o+6].hex())
o=P.r2o(0x72071c); print('bytes @0x72071c:',P.RAW[o:o+16].hex())

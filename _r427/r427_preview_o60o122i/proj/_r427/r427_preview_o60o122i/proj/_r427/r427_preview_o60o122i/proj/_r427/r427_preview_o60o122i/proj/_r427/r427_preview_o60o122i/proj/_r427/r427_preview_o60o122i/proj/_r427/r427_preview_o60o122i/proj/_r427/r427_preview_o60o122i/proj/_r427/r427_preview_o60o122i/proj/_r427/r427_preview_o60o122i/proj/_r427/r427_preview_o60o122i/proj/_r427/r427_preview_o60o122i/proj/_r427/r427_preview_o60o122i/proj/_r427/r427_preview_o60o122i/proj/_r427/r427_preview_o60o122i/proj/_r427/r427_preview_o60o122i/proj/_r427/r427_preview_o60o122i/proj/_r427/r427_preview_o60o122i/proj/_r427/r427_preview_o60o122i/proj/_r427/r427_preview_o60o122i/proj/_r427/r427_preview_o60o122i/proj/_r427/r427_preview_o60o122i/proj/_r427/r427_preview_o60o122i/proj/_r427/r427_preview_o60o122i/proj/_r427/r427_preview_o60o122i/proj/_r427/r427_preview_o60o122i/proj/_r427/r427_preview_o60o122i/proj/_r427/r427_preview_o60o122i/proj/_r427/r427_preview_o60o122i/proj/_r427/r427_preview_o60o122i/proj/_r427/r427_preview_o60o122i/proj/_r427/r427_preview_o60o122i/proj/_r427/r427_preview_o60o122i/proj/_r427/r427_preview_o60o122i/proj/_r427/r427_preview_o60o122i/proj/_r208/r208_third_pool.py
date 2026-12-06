# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def dump(a,cap=0x200,tag=''):
    print('\n=== %s %#x ==='%(tag,a)); n=0
    for i in md.disasm(P.RAW[P.r2o(a):P.r2o(a)+cap],a):
        print('  %x  %-9s %-44s | %s'%(i.address,i.mnemonic,i.op_str,i.bytes.hex())); n+=1
        if i.mnemonic.startswith('ret') and n>1: break
dump(0x403ed0,0x180,'arena ctor?')
dump(0x403730,0x140,'0x403730 (dtor?)')
# 0x4035f0 里的 0x4073c0/0x4073e0
dump(0x4073c0,0x60,'0x4073c0')
dump(0x4073e0,0x60,'0x4073e0')
# 谁调用 0x403ed0
T0=P.B['.text']['lo']; T1=P.B['.text']['hi_file']
INS=[]; off=T0
while off<T1:
    t=min(T1,off+0x10000)
    for x in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(t)],off): INS.append(x)
    off=t
for tgt in (0x403ed0,0x403730,0x4035f0,0x402440,0x402115):
    print('\ncallers %#x:'%tgt,[hex(a) for (a,sz,mn,op) in INS if mn=='call' and op.strip()=='0x%x'%tgt])

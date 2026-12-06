# -*- coding: utf-8 -*-
"""0x510f40 的真名与 0x68c030 关系：0x510ea0 是 0x510e10 的尾段（同函数），
故 0x510eec..0x510f51 是 0x510e10 之后的**独立函数** 0x510ed0（键→序号 0..7 → 表查）。求其入口与调用者。"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('=== bytes 0x510e80..0x510ef0 raw')
print('  ',P.RAW[P.r2o(0x510e80):P.r2o(0x510ef0)].hex())
print('=== disasm 0x510e80..0x510ef0 (aligned from 0x510e80)')
for i in list(md.disasm(P.RAW[P.r2o(0x510e80):P.r2o(0x510ef0)-0x510e80],0x510e80)):
    print('   %04x %-20s %s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str))
print('=== callers of 0x510ed0 / 0x510f40 / 0x510ee0 (byte-level E8 + resync)')
TGT=[0x510ed0,0x510ee0,0x510f40,0x510f30]
S=[x for x in P.SECS if x['name']=='.text'][0]
lo=S['lo']; data=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
for t in TGT:
    hits=[]
    for i in range(len(data)-5):
        if data[i]==0xE8 and lo+i+5+struct.unpack_from('<i',data,i+1)[0]==t: hits.append(lo+i)
    print('   0x%-8x callers=%d %s'%(t,len(hits),[hex(x) for x in hits[:10]]))

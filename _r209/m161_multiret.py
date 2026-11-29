# -*- coding: utf-8 -*-
"""R209-s16 m161：首 ret 截断漏洞 —— 0x414290 完整函数体定界（多 ret 函数）"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; r2o=P.r2o
MD=Cs(CS_ARCH_X86,CS_MODE_32)
o=r2o(0x414290)
print('=== 0x414290..0x414310 线性反汇编 ===')
for i in MD.disasm(RAW[o:o+0x80],0x414290):
    print('  %08x  %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print('=== 0x4142da..0x4142f0 字节 ===')
print(RAW[r2o(0x4142da):r2o(0x4142f0)].hex())

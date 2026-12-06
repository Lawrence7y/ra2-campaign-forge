# -*- coding: utf-8 -*-
"""R212: 复核 R211 F61 三条 limitations 的正误 + __setenvp 本体定名"""
import sys,struct
sys.path.insert(0,'_r211/s0'); import pe_x as X
R=X.RAW
seg=R[X.r2o(0x7cd917):X.r2o(0x7cd93c)]
print('0x7cd917..0x7cd93b bytes:',seg.hex())
print('0xc3 (ret) 字节命中偏移:',[hex(0x7cd917+i) for i,b in enumerate(seg) if b==0xc3])
print('0xc2 (ret imm) 命中:',[hex(0x7cd917+i) for i,b in enumerate(seg) if b==0xc2])
# 0x7d5ac0 完整体
for i in list(X.md_d.disasm(R[X.r2o(0x7d5ac0):X.r2o(0x7d5b78)],0x7d5ac0)):
    print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))

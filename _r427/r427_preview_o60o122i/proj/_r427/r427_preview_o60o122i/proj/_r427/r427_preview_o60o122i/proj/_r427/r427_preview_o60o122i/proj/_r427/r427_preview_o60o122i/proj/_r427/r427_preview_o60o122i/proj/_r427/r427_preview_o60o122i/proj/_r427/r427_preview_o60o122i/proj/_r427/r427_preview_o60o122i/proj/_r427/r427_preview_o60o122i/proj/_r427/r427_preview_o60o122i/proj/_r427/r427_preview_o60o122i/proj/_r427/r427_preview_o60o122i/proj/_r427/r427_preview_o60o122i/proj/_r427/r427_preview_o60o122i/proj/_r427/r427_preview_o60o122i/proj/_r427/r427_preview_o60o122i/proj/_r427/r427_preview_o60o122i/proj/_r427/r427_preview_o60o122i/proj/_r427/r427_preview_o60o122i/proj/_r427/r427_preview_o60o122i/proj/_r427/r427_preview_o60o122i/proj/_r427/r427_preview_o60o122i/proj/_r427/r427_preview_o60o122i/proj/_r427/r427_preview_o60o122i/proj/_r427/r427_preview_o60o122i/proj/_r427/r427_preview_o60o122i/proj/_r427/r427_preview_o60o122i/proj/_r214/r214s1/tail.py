# -*- coding: utf-8 -*-
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; o=X.r2o(0x7d1238)
for i in X.md_d.disasm(R[o:o+0xc0],0x7d1238):
    print('%08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
print('--- 0x7d12e6 头 ===')
o=X.r2o(0x7d12e6)
for k,i in enumerate(X.md_d.disasm(R[o:o+0x60],0x7d12e6)):
    print('%08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
    if k>14: break
print('--- 0x7d12e6 E8 callers / 0x7d1310 tail ---')

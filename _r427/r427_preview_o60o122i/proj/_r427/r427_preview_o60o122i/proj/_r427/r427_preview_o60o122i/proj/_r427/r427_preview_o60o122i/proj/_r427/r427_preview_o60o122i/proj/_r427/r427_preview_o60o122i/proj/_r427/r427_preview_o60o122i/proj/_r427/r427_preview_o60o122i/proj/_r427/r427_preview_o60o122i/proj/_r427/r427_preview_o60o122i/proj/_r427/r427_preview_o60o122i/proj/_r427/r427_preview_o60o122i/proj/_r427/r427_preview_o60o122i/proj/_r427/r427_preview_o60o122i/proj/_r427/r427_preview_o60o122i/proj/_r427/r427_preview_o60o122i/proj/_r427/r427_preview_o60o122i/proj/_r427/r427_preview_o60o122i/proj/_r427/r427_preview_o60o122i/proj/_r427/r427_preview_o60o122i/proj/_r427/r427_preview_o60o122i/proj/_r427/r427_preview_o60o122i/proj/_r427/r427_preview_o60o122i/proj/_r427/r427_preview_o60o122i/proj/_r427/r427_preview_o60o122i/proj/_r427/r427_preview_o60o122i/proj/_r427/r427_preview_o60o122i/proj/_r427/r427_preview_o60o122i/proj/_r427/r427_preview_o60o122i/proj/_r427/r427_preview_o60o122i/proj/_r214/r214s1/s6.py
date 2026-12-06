# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print('=== full windows: 0x7d36d5 body from 0x7d36d5 to 0x7d37c0 ===')
o=X.r2o(0x7d3730); n=0
for i in X.md_d.disasm(R[o:o+0x96],0x7d3730):
    print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str)); n+=1
print('=== 0x7d6aa2..0x7d6c50 middle ===')
o=X.r2o(0x7d6b38)
for i in X.md_d.disasm(R[o:o+0xf0],0x7d6b38): print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))

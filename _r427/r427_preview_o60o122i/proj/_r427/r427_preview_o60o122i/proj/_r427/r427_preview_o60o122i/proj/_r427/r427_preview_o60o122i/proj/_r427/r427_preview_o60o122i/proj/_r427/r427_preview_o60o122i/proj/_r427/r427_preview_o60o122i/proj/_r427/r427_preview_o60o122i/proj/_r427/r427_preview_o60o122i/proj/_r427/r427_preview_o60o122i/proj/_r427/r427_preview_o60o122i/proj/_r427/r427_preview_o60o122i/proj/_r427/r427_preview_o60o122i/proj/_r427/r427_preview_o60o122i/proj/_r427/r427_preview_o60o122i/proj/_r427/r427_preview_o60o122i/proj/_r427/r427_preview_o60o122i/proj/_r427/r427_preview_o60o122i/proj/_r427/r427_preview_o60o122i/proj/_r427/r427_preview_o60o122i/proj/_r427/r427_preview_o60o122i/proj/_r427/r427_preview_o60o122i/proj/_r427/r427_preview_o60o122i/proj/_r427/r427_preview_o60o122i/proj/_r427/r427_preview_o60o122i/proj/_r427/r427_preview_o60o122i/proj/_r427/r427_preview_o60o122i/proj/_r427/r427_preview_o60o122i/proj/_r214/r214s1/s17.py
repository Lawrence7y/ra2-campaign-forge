# -*- coding: utf-8 -*-
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print('=== 0x7daf28 full 123 ins ===')
o=X.r2o(0x7daf28); n=0
for i in X.md_d.disasm(R[o:o+0x150],0x7daf28):
    print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str)); n+=1
    if i.mnemonic.startswith('ret'): break

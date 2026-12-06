# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
for a in (0x7f98d0,0x7f98e0):
    o=X.r2o(a); print(hex(a),repr(R[o:o+0x40]))
print('=== LC_CTYPE cb 0x7d6aa2 body (offset 0x100..0x300) ===')
o=X.r2o(0x7d6ba2); n=0
for i in X.md_d.disasm(R[o:o+0x120],0x7d6ba2):
    print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str)); n+=1
    if n>60: break
print('=== 0x7daf28 head 40 ===')
o=X.r2o(0x7daf28); n=0
for i in X.md_d.disasm(R[o:o+0xc0],0x7daf28):
    print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str)); n+=1
    if n>36: break

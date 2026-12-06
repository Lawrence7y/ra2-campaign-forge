# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print('=== 0x7cdd5a 全函数线性解码（止于 ret 后 8 字节）===')
o=X.r2o(0x7cdd5a); n=0
for i in X.md_d.disasm(R[o:o+0x120],0x7cdd5a):
    print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str)); n+=1
    if i.mnemonic.startswith('ret'): break
print('=== 0x7cde75 起（表装载器）===')
o=X.r2o(0x7cde75); n=0
for i in X.md_d.disasm(R[o:o+0x100],0x7cde75):
    print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str)); n+=1
    if n>50: break

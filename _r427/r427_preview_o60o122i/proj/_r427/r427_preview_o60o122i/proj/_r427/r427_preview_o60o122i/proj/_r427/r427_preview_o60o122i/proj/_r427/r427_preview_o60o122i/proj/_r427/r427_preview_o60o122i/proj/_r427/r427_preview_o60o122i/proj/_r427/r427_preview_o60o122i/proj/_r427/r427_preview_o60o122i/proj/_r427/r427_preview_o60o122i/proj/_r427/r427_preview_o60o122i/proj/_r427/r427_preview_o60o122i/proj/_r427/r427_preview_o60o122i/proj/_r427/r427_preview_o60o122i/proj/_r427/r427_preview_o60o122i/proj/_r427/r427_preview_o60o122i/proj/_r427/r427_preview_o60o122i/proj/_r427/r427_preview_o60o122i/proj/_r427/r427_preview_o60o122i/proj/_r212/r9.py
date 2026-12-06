# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
def dump(va,n=40,maxb=320,label=''):
    print('--- %s %08x'%(label,va))
    for i in list(X.md_d.disasm(R[X.r2o(va):X.r2o(va)+maxb],va))[:n]:
        print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
dump(0x7d35ab,40,label='case table consumer')
print('== raw 0x30 entries byte-exact ==')
for k in range(5):
    b=0x87c958+0x30*k
    print('E%d'%k, R[X.r2o(b):X.r2o(b)+0x30].hex())
print('== 0x87c950..0x87c958 ==',R[X.r2o(0x87c950):X.r2o(0x87c958)].hex())

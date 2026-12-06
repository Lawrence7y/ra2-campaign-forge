# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
def dump(va,n,maxb,label):
    print('--- %s %08x'%(label,va))
    for i in list(X.md_d.disasm(R[X.r2o(va):X.r2o(va)+maxb],va))[:n]:
        print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
dump(0x7d75e0,14,80,'0x7d75e0 (memset?)')
print('xc1 tail dwords 0x815d90..0x815dbc:')
for va in range(0x815d90,0x815dbc,4):
    print('  %08x %08x'%(va,struct.unpack_from('<I',R,X.r2o(va))[0]))
print('xc1 span bytes=%d dwords=%d'%(0x815da4-0x812000,(0x815da4-0x812000)//4))
print('xc2 span bytes=%d dwords=%d'%(0x815dbc-0x815da8,(0x815dbc-0x815da8)//4))
dump(0x7d5a68,26,150,'__setenvp head candidate')

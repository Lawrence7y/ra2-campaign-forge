# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print("== IAT name resolution ==")
for va in [0x7e14ac,0x7e11b4,0x7e1278,0x7e12d4,0x7e1384,0x87c2a0,0x7e15d0,0x7e15dc,0x7e1144]:
    print(hex(va),'->',X.iatn(va),' sec=',X.sec_of(va),' dword=',hex(struct.unpack_from('<I',R,X.r2o(va))[0]) if X.r2o(va) is not None else None)
print("== 0x87c958 table (5 x 0x30) ==")
for k in range(5):
    base=0x87c958+0x30*k
    ds=struct.unpack_from('<12I',R,X.r2o(base))
    print('E%d @%08x'%(k,base),' '.join('%08x'%d for d in ds))
print('0x87ca48 next table head:',R[X.r2o(0x87ca48):X.r2o(0x87ca48)+0x30].hex())
print("== data globals ==")
for va in [0xb78840,0xb78a64,0xb782c4,0x87c584,0xb78b9c,0xb78230,0xb73550,0xa8edd8,0x840a74,0x87f7e8]:
    o=X.r2o(va)
    print(hex(va),'sec=',X.sec_of(va),'dword=',hex(struct.unpack_from('<I',R,o)[0]) if o is not None else 'NORVA')
print("== strings for error table ==")
for va in [0x7f9bec,0x7f9bc0,0x7f9b94,0x7f9b70,0x7f9b44,0x7f9b14,0x7f9af0,0x7f9ac4,0x7f9a8c,0x7f9a64,0x7f9a2c,0x7f99f4]:
    print(hex(va),repr(X.cstr_at(va,90)))
print("== body 0x7c9442 & 0x7cfb13 & 0x7d5f31 & 0x7d5ef8 ==")
for va,n in [(0x7c9442,200),(0x7cfb13,80),(0x7d5f31,60),(0x7d5ef8,60),(0x7d362f,80),(0x7d3679,80),(0x7d36ac,80),(0x7d36d5,80)]:
    ins=list(X.md_d.disasm(R[X.r2o(va):X.r2o(va)+n],va))
    print('--- %08x (%d ins shown)'%(va,len(ins)))
    for i in ins[:26]: print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))

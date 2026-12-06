# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print("== IAT window 0x7e1280..0x7e1300 ==")
for va in range(0x7e1280,0x7e1304,4):
    o=X.r2o(va); print('%08x val=%08x name=%s'%(va,struct.unpack_from('<I',R,o)[0],X.iatn(va)))
print("== error table 0x87cba8 full ==")
for k in range(20):
    b=0x87cba8+8*k
    c,p=struct.unpack_from('<II',R,X.r2o(b))
    if b>=0x87cc38: break
    print('%2d code=%2d(%3d) str@%08x %r'%(k,c,c,p,X.cstr_at(p,60)))
print("== 0x87c958 window each 0x30 full 12 dwords already; check 0x87ca48 is next table ==")
print('0x87c950:',R[X.r2o(0x87c950):X.r2o(0x87c950)+16].hex())
print('== globals that are BSS (not in sections?) ==')
for va in [0xb78840,0xb78a64,0xb782c4,0xb78b9c,0xb78230,0xb782d8,0xb78bb8,0xb7860c]:
    print(hex(va),'sec=',X.sec_of(va))
print('== SECS ==')
for n,s in X.SECS.items() if isinstance(X.SECS,dict) else []:
    print(n,s)

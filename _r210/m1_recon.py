# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw
def gd(va):
    o=r2o(va)
    if o is None: return '(unmapped)'
    d1,d2,d3=struct.unpack_from('<IHH',RAW,o); b=RAW[o+8:o+16]
    return '{%08X-%04X-%04X-%s-%s}'%(d1,d2,d3,b[:2].hex().upper(),b[2:].hex().upper())
def name(at):
    o=r2o(at)
    if o is None: return None
    ln=struct.unpack_from('<I',RAW,o+12)[0]
    if ln<2 or ln>512: return None
    try: return RAW[o+16:o+16+ln].decode('ascii','replace').rstrip('\0')
    except: return None
print("== vtable @0x7ea564 dwords ==")
for i in range(20):
    v=dw(0x7ea564+i*4)
    print('  slot%-2d +0x%02x = 0x%08x'%(i,i*4,v if v is not None else 0))
print("== COL @0x7ea560 = 0x%x"%(dw(0x7ea560) or 0))
col=dw(0x7ea560)
if col:
    print('  COL bytes:',RAW[r2o(col):r2o(col)+28].hex())
    sig,ud,sd,td=struct.unpack_from('<IIII',RAW,r2o(col))
    print('  sig=0x%x ud=0x%x sd=0x%x td=0x%x'%(sig,ud,sd,td))
    print('  TD name:',name(td))
print("== context 0x4e7cd0 ==")
o=r2o(0x4e7cd0); print(' ',RAW[o:o+0x40].hex())
print("== context 0x6bc420 ==")
o=r2o(0x6bc420); print(' ',RAW[o:o+0x40].hex())
print("== 0x7b86b0 head ==")
o=r2o(0x7b86b0-0x40); print(' ',RAW[o:o+0x60].hex())

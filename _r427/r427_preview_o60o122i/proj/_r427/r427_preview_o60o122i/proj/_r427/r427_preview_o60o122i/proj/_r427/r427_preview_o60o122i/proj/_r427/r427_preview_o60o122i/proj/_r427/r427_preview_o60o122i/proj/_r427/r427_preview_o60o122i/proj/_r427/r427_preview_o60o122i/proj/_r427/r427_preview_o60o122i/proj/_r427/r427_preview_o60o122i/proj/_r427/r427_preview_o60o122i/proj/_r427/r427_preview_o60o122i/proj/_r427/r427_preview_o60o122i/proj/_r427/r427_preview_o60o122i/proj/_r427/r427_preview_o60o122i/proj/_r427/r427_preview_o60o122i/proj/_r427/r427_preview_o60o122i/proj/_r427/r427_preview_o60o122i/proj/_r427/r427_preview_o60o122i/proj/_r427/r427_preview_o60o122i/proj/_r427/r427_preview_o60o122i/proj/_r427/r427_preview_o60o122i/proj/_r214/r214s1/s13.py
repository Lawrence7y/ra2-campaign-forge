# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
def d(v):
    o=X.r2o(v); return None if o is None else struct.unpack_from('<I',R,o)[0]
print('=== 0x87c580..0x87c5a8 + 0x87c780..0x87c7a4 dwords ===')
for base in (0x87c580,0x87c590,0x87c784,0x87c794):
    o=X.r2o(base)
    print('-- 0x%x'%base)
    for k in range(0,0x20,4): print('   0x%x %08x'%(base+k,struct.unpack_from('<I',R,o+k)[0]))
print('=== 0x87c59a first 16 words ===')
o=X.r2o(0x87c59a)
print([hex(struct.unpack_from('<H',R,o+2*k)[0]) for k in range(16)])
print('=== 0x87c590 initial = 0x%x  (0x87c59a?) ==='%(d(0x87c590) or 0))
print('=== 0x7d6aa2 tail 0x7d6caf..0x7d6ce6 ===')
o=X.r2o(0x7d6caf)
for i in X.md_d.disasm(R[o:o+0x40],0x7d6caf): print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))

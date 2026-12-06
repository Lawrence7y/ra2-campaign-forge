# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
for a in (0x7f98d8,0x7f98e0,0x7f98e4,0x7f98e8,0x7fa2e0,0x7fa2f0,0x7f9848,0x7f9858,0x87c370,0x87c3f8):
    o=X.r2o(a); print('0x%x raw=%r cstr=%r'%(a,R[o:o+16],X.cstr_at(a,16)))
print('=== 0xb78298 / 0xb78520 area dwords ===')
for base in (0xb78298,0xb78520):
    o=X.r2o(base); print('--0x%x'%base,[hex(struct.unpack_from('<I',R,o+4*k)[0]) for k in range(6)])
print('=== 0x7d4bf0 head 20 ===')
o=X.r2o(0x7d4bf0)
for i in list(X.md_d.disasm(R[o:o+0x60],0x7d4bf0))[:16]: print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
print('=== 0x7cdf2e head 24 ===')
o=X.r2o(0x7cdf2e)
for i in list(X.md_d.disasm(R[o:o+0x80],0x7cdf2e))[:20]: print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))

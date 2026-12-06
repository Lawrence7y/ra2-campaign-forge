# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print('IAT 0x7e1200 =',X.iatn(0x7e1200),' 0x7e1204 =',X.iatn(0x7e1204))
print('=== 0x87c470..0x87c4dc dwords ===')
o=X.r2o(0x87c470)
for k in range(0,0x6c,4):
    print('  0x%x %08x'%(0x87c470+k,struct.unpack_from('<I',R,o+k)[0]))
print('=== 0x7d3640..0x7d36d8 (mbcp_init head) ===')
o=X.r2o(0x7d3640)
for i in X.md_d.disasm(R[o:o+0x98],0x7d3640): print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))

# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print('bytes 0x6bdfe0..0x6be0cb:')
print(R[X.r2o(0x6bdfe0):X.r2o(0x6be0cb)].hex())
# padding scan
i=0x6be0cb
seg=R[X.r2o(0x6bd000):X.r2o(0x6be0cb)]
# find runs of cc / 00 
import re
print('cc runs:',[(hex(0x6bd000+m.start()),m.end()-m.start()) for m in re.finditer(b'\xcc{2,}',seg)][-5:])
print('zero runs:',[(hex(0x6bd000+m.start()),m.end()-m.start()) for m in re.finditer(b'\x00{4,}',seg)][-5:])
print('55 8b ec hits:',[hex(0x6bd000+m.start()) for m in re.finditer(b'\x55\x8b\xec',seg)][-6:])
print('== 0x6bb990 head (EP wrapper?) ==')
for ins in list(X.md_d.disasm(R[X.r2o(0x6bb990):X.r2o(0x6bb990)+80],0x6bb990))[:18]:
    print('   %08x %-9s %s'%(ins.address,ins.mnemonic,ins.op_str))
print('== callers of 0x406d40 / 0x720770 near ==')

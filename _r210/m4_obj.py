# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
def nm(td):
    o=r2o(td+8)
    if o is None: return None
    e=RAW.find(b'\0',o,o+300)
    return RAW[o:e].decode('ascii','replace')
print("== .rdata 0x7ea4f0..0x7ea5d0 ==")
for a in range(0x7ea4f0,0x7ea5d0,4):
    v=dw(a)
    tag=sec(v) or 'virt/none'
    print('  0x%06x = 0x%08x %s'%(a,v,tag))
print("== 0x802390..0x8023e0 ==")
for a in range(0x802390,0x8023e0,4):
    v=dw(a)
    print('  0x%06x = 0x%08x %s'%(a,v,nm(v) if v and r2o(v) else ''))
print("== TD 0x823ef8 ==")
o=r2o(0x823ef8); print('  bytes:',RAW[o:o+0x28].hex())
print('  pVFTable=0x%x name=%s'%(dw(0x823ef8),nm(0x823ef8)))
print("== 5 slot funcs head ==")
for a in (0x429210,0x4e8240,0x4e8250,0x429270,0x4e8260):
    o=r2o(a); print('  0x%08x: %s'%(a,RAW[o:o+24].hex()))
print("== 0x802400 / 0x802448 / 0x8024b0 (slots point to data) ==")
for a in (0x802400,0x802448,0x8024b0):
    o=r2o(a); print('  0x%x: %s'%(a,RAW[o:o+32].hex() if o else 'virt'))

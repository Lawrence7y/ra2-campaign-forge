# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
def dump(va,n,maxb=800,label=''):
    o=X.r2o(va); print('--- %s %08x'%(label,va))
    for i in list(X.md_d.disasm(R[o:o+maxb],va))[:n]:
        print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
dump(0x7d34ee,60,label='__setmbcp rest')
dump(0x7d3679,30,label='cp->lcid')
dump(0x7d9f60,44,label='seh family')
dump(0x7d3380+0x4e,26,label='0x7d3374 tail')
print('== sections ==')
pe=struct.unpack_from('<I',R,0x3c)[0]; nsec=struct.unpack_from('<H',R,pe+6)[0]; opt=struct.unpack_from('<H',R,pe+20)[0]
optb=pe+24
for k in range(nsec):
    o=optb+opt+40*k
    nm=R[o:o+8].rstrip(b'\0').decode(); vs,va,rs,ro=struct.unpack_from('<IIII',R,o+8)
    print('%-9s VA=%08x VS=%07x RAW=%08x RS=%07x'%(nm,va,vs,ro,rs))
def o2va(off):
    for k in range(nsec):
        o=optb+opt+40*k
        vs,va,rs,ro=struct.unpack_from('<IIII',R,o+8)
        if ro<=off<ro+rs: return va+(off-ro), R[o:o+8].rstrip(b'\0').decode()
    return None,None
for off in (0x415db4,0x415db8,0x415dbc,0x415dc0):
    print('file %x ->'%off, o2va(off))

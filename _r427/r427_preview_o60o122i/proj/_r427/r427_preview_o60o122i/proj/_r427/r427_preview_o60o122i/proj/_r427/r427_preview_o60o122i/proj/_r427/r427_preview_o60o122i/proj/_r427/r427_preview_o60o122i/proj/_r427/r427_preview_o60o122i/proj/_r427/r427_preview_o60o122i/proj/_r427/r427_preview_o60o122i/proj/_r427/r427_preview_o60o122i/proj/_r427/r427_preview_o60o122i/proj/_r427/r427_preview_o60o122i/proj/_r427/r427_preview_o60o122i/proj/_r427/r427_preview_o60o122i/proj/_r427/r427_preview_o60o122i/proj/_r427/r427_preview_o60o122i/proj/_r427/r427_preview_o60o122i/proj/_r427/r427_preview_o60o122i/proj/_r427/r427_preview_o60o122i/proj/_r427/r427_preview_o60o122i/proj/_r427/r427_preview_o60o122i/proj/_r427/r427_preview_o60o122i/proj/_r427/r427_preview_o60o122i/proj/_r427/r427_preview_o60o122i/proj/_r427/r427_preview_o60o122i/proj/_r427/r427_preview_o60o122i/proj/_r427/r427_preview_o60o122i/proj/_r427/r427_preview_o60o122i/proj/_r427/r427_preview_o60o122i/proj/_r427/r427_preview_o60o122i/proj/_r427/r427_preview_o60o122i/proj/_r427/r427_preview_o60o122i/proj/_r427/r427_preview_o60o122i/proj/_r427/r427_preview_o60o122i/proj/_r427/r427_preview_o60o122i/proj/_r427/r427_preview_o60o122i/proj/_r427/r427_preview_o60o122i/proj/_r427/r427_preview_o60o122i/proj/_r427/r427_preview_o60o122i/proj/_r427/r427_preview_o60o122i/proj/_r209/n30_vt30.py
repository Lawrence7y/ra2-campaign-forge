# -*- coding: utf-8 -*-
"""vtable 0x7f47d0 的完整 27 槽 + 邻近 0x80bf40 定性（是 COL 对，属 TypeDescriptor 0x842e90 的 RTTI，不是 vtable 槽）。"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
VT=0x7f47d0
print('--- vtable 0x%x 全 27 槽 ---'%VT)
for k in range(27):
    v=P.dw(VT+4*k)
    print('  slot[%2d]=0x%x %s'%(k,v,P.where(v)))
print('--- 0x80bf40 定性 ---')
for a in (0x80bf24,0x80bf40,0x80bf58,0x80bf30):
    sig,off,cd,td,chd=struct.unpack_from('<5I',P.RAW,P.r2o(a))
    print('  0x%x: sig=0x%x off=%d cd=%d td=0x%x chd=0x%x'%(a,sig,off,cd,td,chd))
for td in (0x842e90,):
    vt,sp=struct.unpack_from('<2I',P.RAW,P.r2o(td))
    nm=P.RAW[P.r2o(td)+8:P.r2o(td)+8+60].split(b'\0')[0].decode('latin1')
    print('  TD 0x%x vftable=0x%x name=%r'%(td,vt,nm))
    # which vtable starts right after COL at td? find COLs pointing to td
    hits=[]
    for sec in ('.rdata','.data'):
        s=P.B[sec]; o=P.r2o(s['lo']); blob=P.RAW[o:o+(s['hi_file']-s['lo'])]
        for i in range(0,len(blob)-4,4):
            if struct.unpack_from('<I',blob,i)[0]==td: hits.append(s['lo']+i)
    print('  COL 指向该 TD 的位置:',[hex(x) for x in hits])
    for x in hits: print('      COL 0x%x -> vtable at 0x%x ; 前3槽=%s'%(x,x+16,[hex(P.dw(x+16+4*k) or 0) for k in range(3)]))

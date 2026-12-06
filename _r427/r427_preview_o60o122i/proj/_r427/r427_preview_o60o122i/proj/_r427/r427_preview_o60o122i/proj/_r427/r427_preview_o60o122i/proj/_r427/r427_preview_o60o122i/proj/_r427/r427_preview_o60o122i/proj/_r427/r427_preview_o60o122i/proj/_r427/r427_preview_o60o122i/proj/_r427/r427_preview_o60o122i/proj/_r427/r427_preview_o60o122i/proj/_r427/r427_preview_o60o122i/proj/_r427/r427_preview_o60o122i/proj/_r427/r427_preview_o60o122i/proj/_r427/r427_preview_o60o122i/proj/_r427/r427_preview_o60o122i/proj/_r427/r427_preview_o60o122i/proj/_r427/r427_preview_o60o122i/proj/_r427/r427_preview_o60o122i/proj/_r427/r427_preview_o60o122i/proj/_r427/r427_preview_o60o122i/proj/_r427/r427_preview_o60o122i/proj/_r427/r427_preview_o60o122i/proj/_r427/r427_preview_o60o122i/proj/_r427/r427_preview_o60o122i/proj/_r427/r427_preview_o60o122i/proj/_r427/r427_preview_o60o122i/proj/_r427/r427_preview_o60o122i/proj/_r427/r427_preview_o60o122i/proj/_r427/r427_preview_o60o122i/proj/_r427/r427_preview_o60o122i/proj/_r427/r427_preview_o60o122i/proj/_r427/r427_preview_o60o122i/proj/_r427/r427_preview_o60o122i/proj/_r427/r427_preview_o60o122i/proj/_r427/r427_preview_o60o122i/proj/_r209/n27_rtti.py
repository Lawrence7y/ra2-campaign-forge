# -*- coding: utf-8 -*-
"""vtable 0x7f47d0 的 RTTI 归属与边界（-4 处 COL 指针、COL->TypeDescriptor 名、vtable 长度）。"""
import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
VT=0x7f47d0
col=P.dw(VT-4)
print('vtable 0x%x: [-4]=0x%x (%s)'%(VT,col,P.where(col)))
if col and P.where(col)!='other':
    sig,off,cd,td,hier=P.dw(col),P.dw(col+4),P.dw(col+8),P.dw(col+12),P.dw(col+16)
    print('  COL 0x%x: signature=0x%x offset=%d cdOffset=%d pTypeDescriptor=0x%x pClassHierarchy=0x%x'%(col,sig,off,cd,td,hier))
    if td and P.where(td)!='other':
        vs,rs,raw=struct.unpack_from('<III',P.RAW,P.r2o(td))
        nm=P.RAW[P.r2o(td)+16:P.r2o(td)+16+raw].rstrip(b'\0').decode('latin1')
        print('  TypeDescriptor 0x%x: vftable=0x%x spare=0x%x nameLen=%d name=%r'%(td,vs,rs,raw,nm))
# vtable extent: walk forward until a non-.text slot appears at tail
i=0; slots=[]
while True:
    v=P.dw(VT+4*i)
    if v is None: break
    slots.append((i,v,P.where(v)))
    if i>70: break
    i+=1
print('walked %d slots'%len(slots))
for i,v,w in slots:
    if i<3 or i>22: print('   slot[%d]=0x%x %s'%(i,v,w))

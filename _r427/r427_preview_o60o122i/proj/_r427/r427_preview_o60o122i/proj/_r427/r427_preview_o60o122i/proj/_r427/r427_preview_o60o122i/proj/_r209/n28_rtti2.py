# -*- coding: utf-8 -*-
"""修正 RTTI 解析：TypeDescriptor = {vftable ptr(4), spare(4), char name[]}。"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
VT=0x7f47d0
col=P.dw(VT-4)
print('vtable 0x%x [-4]=0x%x %s'%(VT,col,P.where(col)))
sig,off,cd,td,hier=struct.unpack_from('<5I',P.RAW,P.r2o(col))
print('COL: sig=0x%x off=%d cd=%d td=0x%x chd=0x%x'%(sig,off,cd,td,hier))
vt2,spare=struct.unpack_from('<2I',P.RAW,P.r2o(td))
nm=P.RAW[P.r2o(td)+8:P.r2o(td)+8+80].split(b'\0')[0].decode('latin1')
print('TD 0x%x: vftable=0x%x spare=0x%x name=%r'%(td,vt2,spare,nm))
# class hierarchy descriptor
nbase=P.dw(hier)
print('CHD 0x%x: numBase=%d'%(hier,nbase if nbase is not None else -1))
# vtable extent: consecutive .text slots starting at VT
i=0
while i<120:
    v=P.dw(VT+4*i)
    if v is None: break
    w=P.where(v)
    if w!='.text': print('  slot[%d]=0x%x %s  <-- 非 .text 终止'%(i,v,w)); break
    i+=1
print('vtable 0x%x 连续 .text 槽数=%d'%(VT,i))
for k in range(24,min(i,40)):
    print('   slot[%d]=0x%x'%(k,P.dw(VT+4*k)))

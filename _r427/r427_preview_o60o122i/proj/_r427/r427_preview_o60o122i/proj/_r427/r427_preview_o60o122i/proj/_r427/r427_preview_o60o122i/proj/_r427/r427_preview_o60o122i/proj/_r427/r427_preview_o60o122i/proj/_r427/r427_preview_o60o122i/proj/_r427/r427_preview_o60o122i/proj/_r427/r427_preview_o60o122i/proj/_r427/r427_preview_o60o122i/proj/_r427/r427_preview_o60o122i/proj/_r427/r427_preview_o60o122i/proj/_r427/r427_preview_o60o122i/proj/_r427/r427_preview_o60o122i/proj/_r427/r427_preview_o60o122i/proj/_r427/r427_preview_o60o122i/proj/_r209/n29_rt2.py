# -*- coding: utf-8 -*-
"""CHD 基类表 + TeamTypes 段名字符串引用 + vtable 0x7f47d0 邻接 0x80bf40 定性。"""
import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
CHD=0x80bf00
sig,attr,nbase,pbase=struct.unpack_from('<4I',P.RAW,P.r2o(CHD))
print('CHD 0x%x: sig=%d attr=%d numBase=%d pBaseArray=0x%x'%(CHD,sig,attr,nbase,pbase))
arr=[]
for k in range(nbase):
    d=P.dw(pbase+4*k)
    tdc,cont=P.dw(d),P.dw(d+4)
    vt,sp=struct.unpack_from('<2I',P.RAW,P.r2o(tdc))
    nm=P.RAW[P.r2o(tdc)+8:P.r2o(tdc)+8+60].split(b'\0')[0].decode('latin1')
    arr.append((k,hex(d),cont,nm))
    print('   base[%d] desc=0x%x cont=%d name=%r'%(k,d,cont,nm))
# TeamTypes 字符串定位与引用
raw=P.RAW
idx=raw.find(b'TeamTypes\0')
va=None
for s in ('.data','.rdata'):
    sec=P.B[s]
    o=P.r2o(sec['lo']); blob=raw[o:o+(sec['hi_file']-sec['lo'])]
    i=blob.find(b'TeamTypes\0')
    if i>=0: va=sec['lo']+i; break
print('TeamTypes 字符串 VA=0x%x'%va)
T0,T1=P.B['.text']['lo'],P.B['.text']['hi_file']
blob=raw[P.r2o(T0):P.r2o(T1)]
hits=[]
for i in range(len(blob)-5):
    if blob[i]==0x68 and struct.unpack_from('<I',blob,i+1)[0]==va: hits.append(T0+i)
print('push imm32 TeamTypes 站点=%d %s'%(len(hits),[hex(x) for x in hits]))
INS=[]
off=T0
while off<T1:
    e=min(T1,off+0x10000)
    for x in md.disasm_lite(raw[P.r2o(off):P.r2o(e)],off): INS.append(x)
    off=e
al=[a for (a,sz,mn,op) in INS if mn=='push' and op.strip()=='0x%x'%va]
print('对齐臂 push TeamTypes=%d %s 同集=%s'%(len(al),[hex(x) for x in al],sorted(al)==sorted(hits)))
# 邻接
print('vtable 末尾 0x7f47d0+27*4=0x%x, 该处 dword=0x%x (%s)'%(0x7f47d0+108,P.dw(0x7f47d0+108),P.where(P.dw(0x7f47d0+108))))
print('0x80bf40 dwords:',[hex(P.dw(0x80bf40+4*k) or 0) for k in range(6)])
print('0x80bf40 [-4]=',hex(P.dw(0x80bf3c) or 0),P.where(P.dw(0x80bf3c)))
# 0x80bf00 (CHD) 与 0x80bf10 (COL) 与 0x80bf40 的关系
print('0x80bf00..0x80bf60 dwords:',[hex(P.dw(0x80bf00+4*k) or 0) for k in range(24)])

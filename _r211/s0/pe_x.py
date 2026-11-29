# -*- coding: utf-8 -*-
"""R211 本地助手：PE 映射 + IAT 名字 + CFG 定体（<=64KB 分块，仅命中开 detail）"""
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec_of=P.sec_of; B=P.B; SECS=P.SECS
pe=struct.unpack_from('<I',RAW,0x3c)[0]; IB=struct.unpack_from('<I',RAW,pe+24+28)[0]
def _dd(i): return struct.unpack_from('<II',RAW,pe+24+96+8*i)
def build_iat():
    rva,sz=_dd(1); o=r2o(IB+rva); IAT={}
    while True:
        oft,ts,fc,nm,ft=struct.unpack_from('<IIIII',RAW,o)
        if oft==0 and nm==0 and ft==0: break
        no=r2o(IB+nm); dll=RAW[no:RAW.find(b'\0',no)].decode('latin1')
        t=r2o(IB+(oft or ft)); slot=IB+ft
        while True:
            v=struct.unpack_from('<I',RAW,t)[0]
            if v==0: break
            if v&0x80000000: IAT[slot]='%s.#%d'%(dll,v&0x7fffffff)
            else:
                ho=r2o(IB+v); IAT[slot]='%s.%s'%(dll,RAW[ho+2:RAW.find(b'\0',ho+2)].decode('latin1'))
            slot+=4; t+=4
        o+=20
    return IAT
IAT=build_iat()
def iatn(va): return IAT.get(va)
md_l=Cs(CS_ARCH_X86,CS_MODE_32); md_l.detail=False
md_l.skipdata=True
md_d=Cs(CS_ARCH_X86,CS_MODE_32); md_d.detail=True
def insns(va,n,maxb=4000):
    """从 va 线性解码 n 条（skipdata 关，块内局部切片）"""
    o=r2o(va)
    if o is None: return []
    out=[]
    for i in md_d.disasm(RAW[o:o+maxb],va):
        out.append(i)
        if len(out)>=n: break
    return out
def cstr_at(va,m=120):
    o=r2o(va)
    if o is None: return None
    e=RAW.find(b'\0',o,o+m)
    return RAW[o:e].decode('latin1') if e>0 else None

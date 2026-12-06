# -*- coding: utf-8 -*-
"""0x6f1090 / 0x6f1550 的调用链取证：E8 暴力臂 + 对齐臂 双臂；以及 .rdata 中含这两个地址的 vtable 位置。"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T0=P.B['.text']['lo'];T1=P.B['.text']['hi_file']
blob=P.RAW[P.r2o(T0):P.r2o(T1)]
def brute(t):
    out=[]
    for i in range(len(blob)-5):
        if blob[i]==0xE8 and T0+i+5+struct.unpack_from('<i',blob,i+1)[0]==t: out.append(T0+i)
    return out
INS=[]
off=T0
while off<T1:
    e=min(T1,off+0x10000)
    for x in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(e)],off): INS.append(x)
    off=e
def aligned(t):
    return [a for (a,sz,mn,op) in INS if mn=='call' and op.strip()=='0x%x'%t]
print('线性臂 ins=%d'%len(INS))
for t in (0x6f1090,0x6f1550,0x6f1550-0x4c0,0x410a60,0x410b90):
    b=brute(t); a=aligned(t)
    print('  call 0x%-8x brute=%d %s | aligned=%d %s | 同集=%s'%(t,len(b),[hex(x) for x in b],len(a),[hex(x) for x in a],sorted(b)==sorted(a)))
# vtable membership: search .rdata+.data for dword equal to target
def vt_refs(t):
    hits=[]
    for sec in ('.rdata','.data'):
        s=P.B[sec]; o=P.r2o(s['lo'])
        blob2=P.RAW[o:o+(s['hi_file']-s['lo'])]
        for i in range(0,len(blob2)-4,4):
            if struct.unpack_from('<I',blob2,i)[0]==t: hits.append(s['lo']+i)
    return hits
for t in (0x6f1090,0x6f1550):
    r=vt_refs(t)
    print('  dword refs of 0x%x in .rdata/.data: %d %s'%(t,len(r),[hex(x) for x in r]))
    for x in r: print('      at 0x%x : 前4 dword=%s'%(x,[hex(P.dw(x-16+4*k) or 0) for k in range(5)]))

# -*- coding: utf-8 -*-
"""双臂：call dword ptr [reg+0x64] (slot25) / [reg+0x68] (slot26) 站点统计。"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T0,T1=P.B['.text']['lo'],P.B['.text']['hi_file']
raw=P.RAW; blob=raw[P.r2o(T0):P.r2o(T1)]
def brute(disp):
    out=[]
    b=bytes([disp])
    for i in range(len(blob)-3):
        if blob[i]==0xFF and 0x50<=blob[i+1]<=0x57 and blob[i+2]==disp: out.append(T0+i)
        # disp32 形式 ff 9x disp32 (call [reg+disp32])
        if blob[i]==0xFF and 0x90<=blob[i+1]<=0x97:
            if struct.unpack_from('<i',blob,i+2)[0]==disp: out.append(T0+i)
    return out
INS=[]
off=T0
while off<T1:
    e=min(T1,off+0x10000)
    for x in md.disasm_lite(raw[P.r2o(off):P.r2o(e)],off): INS.append(x)
    off=e
print('线性臂 ins=%d'%len(INS))
for disp in (0x64,0x68):
    b=brute(disp)
    a=[x[0] for x in INS if x[2]=='call' and re.match(r'^dword ptr \[[a-z0-9]+ \+ 0x%x\]$'%disp,x[3].strip())]
    print('call [reg+0x%02x]: brute=%d aligned=%d 同集=%s'%(disp,len(b),len(a),sorted(b)==sorted(a)))
    if sorted(b)!=sorted(a):
        print('   brute-only:',[hex(x) for x in sorted(set(b)-set(a))])
        print('   aligned-only:',[hex(x) for x in sorted(set(a)-set(b))])

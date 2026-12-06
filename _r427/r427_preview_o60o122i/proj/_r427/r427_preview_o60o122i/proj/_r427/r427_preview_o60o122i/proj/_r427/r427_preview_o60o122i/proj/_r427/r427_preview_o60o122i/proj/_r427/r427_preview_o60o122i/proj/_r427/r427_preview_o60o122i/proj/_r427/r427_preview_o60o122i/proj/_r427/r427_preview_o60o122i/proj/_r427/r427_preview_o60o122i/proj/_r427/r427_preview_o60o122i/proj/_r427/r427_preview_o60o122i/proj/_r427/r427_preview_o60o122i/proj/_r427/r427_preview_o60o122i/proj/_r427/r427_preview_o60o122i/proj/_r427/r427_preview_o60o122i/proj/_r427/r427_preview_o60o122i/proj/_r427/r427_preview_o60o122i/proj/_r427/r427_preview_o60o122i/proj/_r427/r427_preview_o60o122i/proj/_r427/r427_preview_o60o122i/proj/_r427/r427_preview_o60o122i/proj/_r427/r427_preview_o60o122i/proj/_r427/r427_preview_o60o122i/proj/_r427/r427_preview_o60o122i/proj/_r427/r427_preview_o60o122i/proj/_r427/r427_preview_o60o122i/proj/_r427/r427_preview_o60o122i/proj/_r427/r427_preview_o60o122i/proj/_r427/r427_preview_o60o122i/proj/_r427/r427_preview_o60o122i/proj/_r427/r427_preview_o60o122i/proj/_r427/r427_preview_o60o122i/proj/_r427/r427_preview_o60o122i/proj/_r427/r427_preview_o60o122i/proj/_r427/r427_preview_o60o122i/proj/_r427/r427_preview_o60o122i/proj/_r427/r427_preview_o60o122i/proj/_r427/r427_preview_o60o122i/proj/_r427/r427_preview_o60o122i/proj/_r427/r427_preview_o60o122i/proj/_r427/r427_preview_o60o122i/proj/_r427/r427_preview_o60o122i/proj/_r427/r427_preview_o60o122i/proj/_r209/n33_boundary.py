# -*- coding: utf-8 -*-
"""第四臂：指令边界裁决臂。对每个字节候选 a，尝试从 a-15..a-1 的任一偏移起解码，看是否能精确落到 a
且该处解出 call dword ptr [reg+disp]。能落到 => REAL；否则 => 内联数据/立即数误命中。"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T0,T1=P.B['.text']['lo'],P.B['.text']['hi_file']
raw=P.RAW
def brute(disp):
    blob=raw[P.r2o(T0):P.r2o(T1)]; out=set()
    for i in range(len(blob)-3):
        if blob[i]==0xFF and 0x50<=blob[i+1]<=0x57 and blob[i+2]==disp: out.add(T0+i)
        if blob[i]==0xFF and 0x90<=blob[i+1]<=0x97 and struct.unpack_from('<i',blob,i+2)[0]==disp: out.add(T0+i)
        if blob[i]==0xFF and 0x54<=blob[i+1]<=0x57 or (blob[i]==0xFF and blob[i+1] in (0x94,0x95,0x96,0x97)):
            pass
    # SIB forms ff 54 24 disp8 ; ff 94 24 disp32
    for i in range(len(blob)-8):
        if blob[i]==0xFF and blob[i+1] in (0x54,0x55,0x56,0x57) and blob[i+2]==0x24 and blob[i+3]==disp: out.add(T0+i)
        if blob[i]==0xFF and blob[i+1] in (0x94,0x95,0x96,0x97) and blob[i+2]==0x24 and struct.unpack_from('<i',blob,i+3)[0]==disp: out.add(T0+i)
    return out
def lands(a,disp):
    """从 a-k 起解码（k=1..15），若某偏移产生恰好落在 a 的指令序列，且 a 处是 call [reg+disp]，则 REAL。"""
    for k in range(1,16):
        st=a-k
        o=P.r2o(st)
        if o is None: continue
        ins=list(md.disasm(raw[o:o+64],st))
        for i in ins:
            if i.address==a:
                return (i.mnemonic=='call' and re.search(r'\[[a-z0-9]+ \+ 0x%x\]'%disp,i.op_str) is not None), i
            if i.address>a: break
    return False,None
for disp in (0x64,0x68):
    cand=sorted(brute(disp))
    real=[];fake=[]
    for a in cand:
        ok,i=lands(a,disp)
        (real if ok else fake).append(a)
    print('== disp 0x%02x 字节候选=%d REAL=%d FAKE=%d'%(disp,len(cand),len(real),len(fake)))
    print('   REAL:',[hex(x) for x in real])
    print('   FAKE 前20:',[hex(x) for x in fake[:20]])

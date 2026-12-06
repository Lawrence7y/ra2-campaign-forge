# -*- coding: utf-8 -*-
"""call 计数终局口径：字节级 E8 候选 + 局部重同步校验（从 c-W 起线性解码，看 c 是否落在边界上）。
W 取多值 0x10/0x20/0x40，任一 W 使 c 落在边界 ⇒ REAL；全部 W 均落在指令内部 ⇒ FAKE；否则 UNKNOWN。"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
TGT=[0x410a60,0x410b90,0x475540,0x475610,0x510f60,0x510fb0,0x510e10,0x5117d0,0x526b00,0x526810,0x510d10,0x502d30,0x5113f0,0x510cf0]
S=[x for x in P.SECS if x['name']=='.text'][0]
lo=S['lo']; data=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
cand={t:[] for t in TGT}
for i in range(len(data)-5):
    if data[i]==0xE8:
        t=lo+i+5+struct.unpack_from('<i',data,i+1)[0]
        if t in cand: cand[t].append(lo+i)
def resync(c,Ws=(0x10,0x20,0x40,0x80)):
    st=set()
    for W in Ws:
        a=c-W; cur=a
        while cur<c:
            b=list(md.disasm(P.RAW[P.r2o(cur):P.r2o(cur)+16],cur,count=1))
            if not b: break
            nx=b[0].address+b[0].size
            if nx==c: st.add('B'); break
            if nx>c: st.add('I'); break
            cur=nx
    if 'B' in st: return 'REAL'
    return 'FAKE' if 'I' in st else 'UNKNOWN'
print('%-9s %-6s %-12s %s'%('target','bytes','REAL/FAKE/UNK','REAL list (first 8)'))
summary={}
for t in TGT:
    bs=cand[t]; r=[];f=[];u=[]
    for c in bs:
        v=resync(c)
        (r if v=='REAL' else f if v=='FAKE' else u).append(c)
    summary[t]=r
    print('0x%-7x %-6d %2d/%-2d/%-2d      %s'%(t,len(bs),len(r),len(f),len(u),[hex(x) for x in r[:8]]))
print()
print('=== 终局计数（REAL）')
for t in TGT: print('  call 0x%-7x REAL=%-3d'%(t,len(summary[t])))

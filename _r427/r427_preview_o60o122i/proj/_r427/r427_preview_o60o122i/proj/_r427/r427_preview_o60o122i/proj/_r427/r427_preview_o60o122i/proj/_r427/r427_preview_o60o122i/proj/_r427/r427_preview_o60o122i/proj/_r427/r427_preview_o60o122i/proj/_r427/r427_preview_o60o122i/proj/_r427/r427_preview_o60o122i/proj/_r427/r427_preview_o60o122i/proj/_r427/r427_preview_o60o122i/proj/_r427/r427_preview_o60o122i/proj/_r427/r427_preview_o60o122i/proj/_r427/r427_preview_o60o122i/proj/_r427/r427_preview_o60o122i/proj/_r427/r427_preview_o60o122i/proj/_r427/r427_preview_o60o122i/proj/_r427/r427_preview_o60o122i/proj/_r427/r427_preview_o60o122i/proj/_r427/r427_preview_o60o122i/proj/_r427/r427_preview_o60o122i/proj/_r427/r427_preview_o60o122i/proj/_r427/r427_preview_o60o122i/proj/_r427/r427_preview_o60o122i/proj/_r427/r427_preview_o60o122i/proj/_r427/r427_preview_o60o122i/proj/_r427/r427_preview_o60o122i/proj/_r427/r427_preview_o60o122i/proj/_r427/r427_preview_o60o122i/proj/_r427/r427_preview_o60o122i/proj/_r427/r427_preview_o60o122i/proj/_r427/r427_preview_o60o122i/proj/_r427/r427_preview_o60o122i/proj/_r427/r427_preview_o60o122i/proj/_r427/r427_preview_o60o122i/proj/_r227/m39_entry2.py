# -*- coding: utf-8 -*-
"""R227 m39：0x6f07c3 所在函数入口（ret+填充法，向前扫到 0x6f0400）+ 到达点 + 该函数写 vftable 族。"""
import sys, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]
k=bisect.bisect_left(ADDR,0x6f07c3)-1
ent=None
while k>0:
    a=ADDR[k]
    if a<0x6f0400: break
    sz,mn,ops=INS[k][1],INS[k][2],INS[k][3]
    if mn in ('ret','retf','int3'):
        nxt=ADDR[k+1]; end=a+sz
        blob=DATA[f2o(end):f2o(nxt)]
        if nxt-end<=64 and all(b in (0x90,0xcc) for b in blob):
            ent=nxt; break
    k-=1
print("0x6f07c3 所属函数入口 = %s"%(('%08x'%ent) if ent else '?'))
if ent:
    e=INS[bisect.bisect_left(ADDR,ent)]
    print("  首指令: %08x %-8s %-24s %s"%(e[0],e[2],e[3],DATA[f2o(e[0]):f2o(e[0])+e[1]].hex()))
    # 函数内全部写 [esi] vftable 与 +0xf2/+0xf3
    vf=[];f2=[]
    for a,sz,mn,ops in INS:
        if ent<=a<0x6f0900:
            if mn=='mov' and ops.startswith('dword ptr [esi], 0x'): vf.append((a,ops))
            if '+ 0xf2]' in ops or '+ 0xf3]' in ops: f2.append((a,mn,ops))
    print("  函数内 vftable 写: %s"%[('%08x'%a,o) for a,o in vf])
    print("  函数内 +0xf2/+0xf3: %s"%[('%08x'%a,m,o) for a,m,o in f2])
    r=[a for a,sz,mn,ops in INS if mn in ('call','jmp') and ops=='0x%x'%ent]
    print("  到达 %08x 的 call/jmp: %d %s"%(ent,len(r),['%08x'%x for x in r]))
    import struct
    from lib_pe import SECS
    pat=struct.pack('<I',ent); tot=sum(DATA[raw:raw+rs].count(pat) for n,va,vs,raw,rs in SECS)
    print("  作为 dword 出现: %d 次"%tot)

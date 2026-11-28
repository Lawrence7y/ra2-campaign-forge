# -*- coding: utf-8 -*-
"""R228 m7：0x7c8b3d / 0x7c8e17 定性 + 0x6f06e0 归属函数（是否函数入口）+ 两对同构槽的字节级差"""
import sys, struct, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]; IDX={a:k for k,a in enumerate(ADDR)}
CALLT={int(o,16) for a,sz,mn,o in INS if mn=='call' and o.startswith('0x')}
def dump(a,n=40):
    k=IDX.get(a)
    if k is None: return ["  %08x NOT-INSTRUCTION-BOUNDARY"%a]
    out=[]
    for x in range(k,min(len(INS),k+n)):
        ad,sz,mn,ops=INS[x]
        out.append("  %08x %-8s %-40s %s"%(ad,mn,ops,DATA[f2o(ad):f2o(ad)+sz].hex()))
        if mn.startswith('ret'): break
    return out
print("== A 0x7c8b3d ==")
print("\n".join(dump(0x7c8b3d)))
print("\n== B 0x7c8e17 ==")
print("\n".join(dump(0x7c8e17)))
print("\n== C 0x6f06e0 是否指令边界 / 所属函数 ==")
print("  in IDX:",0x6f06e0 in IDX, " in CALLT:",0x6f06e0 in CALLT)
# 向前找最近 ret 或 int3 后接填充
k=bisect.bisect_right(ADDR,0x6f06e0)-1
print("  最近 <= 的指令起点 %08x mn=%s ops=%s  (差 %d)"%(INS[k][0],INS[k][2],INS[k][3],0x6f06e0-INS[k][0]))
print("\n== D 0x6f0600..0x6f0700 指令流 ==")
for ad,sz,mn,ops in INS:
    if 0x6f0600<=ad<=0x6f0700: print("  %08x %-8s %-44s %s"%(ad,mn,ops,DATA[f2o(ad):f2o(ad)+sz].hex()))
print("\n== E 0x6f06e0 前 64 字节原始 ==")
print("  "+DATA[f2o(0x6f06a0):f2o(0x6f06e0)].hex())
print("  "+DATA[f2o(0x6f06e0):f2o(0x6f06e0)+64].hex())
def norm(a,n=60):
    k=IDX.get(a); out=[]
    if k is None: return out
    for x in range(k,min(len(INS),k+n)):
        ad,sz,mn,ops=INS[x]
        if mn=='call' and ops.startswith('0x'):
            out.append((mn,'CALL',sz))
        else:
            out.append((mn,ops,sz))
        if mn.startswith('ret'): break
    return out
print("\n== F 同构槽归一化比对（call 目标抹除）==")
for a,b,name in ((0x589060,0x5ad570,'slot0 dtor'),(0x589e00,0x5ac5d0,'slot5'),(0x589d90,0x5ac5a0,'slot3'),(0x589ce0,0x5ad010,'slot2'),(0x589dc0,0x5ad0c0,'slot4')):
    A=norm(a); B=norm(b)
    diff=[(i,A[i],B[i]) for i in range(min(len(A),len(B))) if A[i]!=B[i]]
    print("  %s: %08x(%d) vs %08x(%d) 同=%s 差异 %d 处"%(name,a,len(A),b,len(B),len(A)==len(B) and not diff,len(diff)))
    for i,x,y in diff[:6]: print("     [%d] %s | %s"%(i,x,y))

# -*- coding: utf-8 -*-
"""R228 m23：+0xf2/+0xf3 站点计数的字节级独立反控（不经 op_str）+ 0x7c3708 取值器定性"""
import sys, struct
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
IDX={i[0]:k for k,i in enumerate(INS)}
print("== A 字节级反控：指令末 5 字节 = f2 00 00 00 且 ModRM&0xC7==0x86（[esi+disp32]）==")
def byte_scan(off):
    pat=bytes([off,0,0,0]); out=[]
    for a,sz,mn,ops in INS:
        if sz<6: continue
        b=DATA[f2o(a):f2o(a)+sz]
        if b[-4:]!=pat: continue
        modrm=b[-5]
        if modrm & 0xC7 != 0x86: continue   # rm=110 + mod=10 (disp32)
        out.append((a,mn,ops))
    return out
for off in (0xf2,0xf3):
    L=byte_scan(off)
    print("  +0x%x : %d 处"%(off,len(L)))
    for a,mn,ops in L: print("    %08x %-6s %s"%(a,mn,ops))
print("\n== B op_str 口径对照 ==")
for off in (0xf2,0xf3):
    L=[(a,mn,ops) for a,sz,mn,ops in INS if '[esi + 0x%x]'%off in ops]
    print("  +0x%x : %d 处（写 %d）"%(off,len(L),len([1 for a,mn,ops in L if mn=='mov' and ops.split(',')[0].endswith(']')])))
print("\n== C 全基址口径 ==")
import re
REG='(?:e[a-d]x|e[sd]i|ebp|e[sb]p)'
for off in (0xf2,0xf3):
    p=re.compile(r'\[(%s)\s*\+\s*0x%x\]'%(REG,off))
    L=[(a,p.search(ops).group(1),mn,ops) for a,sz,mn,ops in INS if p.search(ops)]
    from collections import Counter
    print("  +0x%x : %d 处，基址分布 %s"%(off,len(L),Counter(x[1] for x in L)))
print("\n== D 0x7c3708 取值器 ==")
k=IDX[0x7c3708]
for x in range(k,min(len(INS),k+24)):
    a,sz,mn,ops=INS[x]
    print("   %08x %-8s %-42s %s"%(a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex()))
    if mn.startswith('ret'): break
print("\n== E 0x7c3708 的调用点（全 .text 对齐 call）==")
print("  ", [hex(i[0]) for i in INS if i[2]=='call' and i[3]=='0x7c3708'])
print("\n== F 0x5de397 / 0x4dc76d 上下文（反控：非对象字段）==")
for t in (0x5de397,0x4dc76d):
    k=IDX[t]
    for x in range(max(0,k-4),min(len(INS),k+5)):
        a,sz,mn,ops=INS[x]
        print("   %s %08x %-8s %s"%('>>' if a==t else '  ',a,mn,ops))
    print()

# -*- coding: utf-8 -*-
"""R228 m8：0x6f06e0 的到达面（对齐 call/jmp 站点）+ 完整函数体 + 0x7ed480/0x7ed9bc 栈站点上下文"""
import sys, struct, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]; IDX={a:k for k,a in enumerate(ADDR)}
CALLT={}
for a,sz,mn,ops in INS:
    if mn=='call' and ops.startswith('0x'):
        CALLT.setdefault(int(ops,16),[]).append(a)
print("== A 0x6f06e0 的 call 站点 ==")
for s in CALLT.get(0x6f06e0,[]):
    k=IDX[s]
    print("  站点 %08x :"%s)
    for x in range(max(0,k-6),min(len(INS),k+3)):
        ad,sz,mn,ops=INS[x]
        print("    %s %08x %-8s %s"%('>>' if ad==s else '  ',ad,mn,ops))
print("  总计 %d 处"%len(CALLT.get(0x6f06e0,[])))
print("  jmp 站点:", [a for a,sz,mn,ops in INS if mn=='jmp' and ops=='0x6f06e0'])
print("\n== B 0x6f06e0 完整函数体 ==")
k=IDX[0x6f06e0]
for x in range(k,len(INS)):
    ad,sz,mn,ops=INS[x]
    if x>k and ad in CALLT and (len(CALLT[ad])>0) and ad!=0x6f06e0:
        print("  --- 遇到新函数入口 %08x，止"%ad); break
    print("  %08x %-8s %-44s %s"%(ad,mn,ops,DATA[f2o(ad):f2o(ad)+sz].hex()))
    if mn.startswith('ret'):
        nxt=INS[x+1] if x+1<len(INS) else None
        if nxt and DATA[f2o(ad+sz):f2o(ad+sz)+1]==b'\x90':
            print("  --- ret 后接 nop，止"); break
print("\n== C 0x565ac3 / 0x75edb4 上下文 ==")
for t in (0x565ac3,0x75edb4,0x59b916,0x5fded3):
    k=IDX[t]
    print("  --- %08x"%t)
    for x in range(max(0,k-8),min(len(INS),k+8)):
        ad,sz,mn,ops=INS[x]
        print("    %s %08x %-8s %s"%('>>' if ad==t else '  ',ad,mn,ops))

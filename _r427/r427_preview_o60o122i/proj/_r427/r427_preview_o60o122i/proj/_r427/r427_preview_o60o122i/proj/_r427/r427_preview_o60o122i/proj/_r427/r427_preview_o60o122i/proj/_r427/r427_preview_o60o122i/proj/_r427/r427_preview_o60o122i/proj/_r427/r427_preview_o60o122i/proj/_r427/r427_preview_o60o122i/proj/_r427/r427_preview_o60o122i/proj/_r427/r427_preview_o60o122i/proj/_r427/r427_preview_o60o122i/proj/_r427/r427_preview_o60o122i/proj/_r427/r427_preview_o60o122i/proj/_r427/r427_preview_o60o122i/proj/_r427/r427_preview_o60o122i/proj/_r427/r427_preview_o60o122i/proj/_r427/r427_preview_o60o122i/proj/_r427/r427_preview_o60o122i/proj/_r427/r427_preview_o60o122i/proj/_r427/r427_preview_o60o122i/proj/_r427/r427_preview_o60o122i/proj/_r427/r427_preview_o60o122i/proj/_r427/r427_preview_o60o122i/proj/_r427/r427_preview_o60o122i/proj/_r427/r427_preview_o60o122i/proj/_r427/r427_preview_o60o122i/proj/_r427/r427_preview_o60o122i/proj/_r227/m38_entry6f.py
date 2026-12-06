# -*- coding: utf-8 -*-
"""R227 m38：0x6f07c3 所在函数的入口与全部到达点（核审计 E4「.text 内无直接 call/jmp」）。"""
import sys, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]
def idx(a):
    k=bisect.bisect_left(ADDR,a); return k if k<len(ADDR) and ADDR[k]==a else -1
# 找 [0x6f0700,0x6f07c3) 内最近的分界：ret/int3 + 全 90 填充
print("== A 0x6f0740..0x6f07c8 对齐流 ==")
for a,sz,mn,ops in INS:
    if 0x6f0740<=a<0x6f07c8:
        print("  %08x %-8s %-30s %s"%(a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex()))
print("\n== B 0x6f0790..0x6f07c3 原始字节 ==")
print("  "+DATA[f2o(0x6f0790):f2o(0x6f07c3)].hex())
print("\n== C 到达 0x6f0781 / 0x6f0796 / 0x6f07c3 的 call/jmp ==")
for t in (0x6f0781,0x6f0796,0x6f07c3):
    r=[a for a,sz,mn,ops in INS if mn in ('call','jmp') and ops=='0x%x'%t]
    print("  %08x : %d %s"%(t,len(r),['%08x'%x for x in r]))
print("\n== D 该函数作为 dword 出现的次数（五节）==")
import struct
from lib_pe import SECS
for t in (0x6f0781,0x6f0796):
    pat=struct.pack('<I',t); tot=0
    for n,va,vs,raw,rs in SECS: tot+=DATA[raw:raw+rs].count(pat)
    print("  %08x dword 出现 %d 次"%(t,tot))

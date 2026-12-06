# -*- coding: utf-8 -*-
"""R227 m9：0x7c2590 唯一调用者 0x7597a0 的函数边界与完整体；VQA 对象 [ebx] vftable 来源；
以及 0x7c2d00/0x7c3750 到达点正控复算。"""
import sys, struct, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]
def idx(a):
    k=bisect.bisect_left(ADDR,a); return k if k<len(ADDR) and ADDR[k]==a else -1
print("== A 0x7597a0..0x759860 完整体 ==")
for a,sz,mn,ops in INS:
    if 0x759798<=a<0x759870:
        print("  %08x %-8s %-34s %s"%(a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex()))
print("\n== B 0x7597a0 前边界（0x759780..0x7597a0）==")
print("  "+DATA[f2o(0x759780):f2o(0x7597a0)].hex())
print("\n== C 0x7597a0 的调用点（对齐 call/jmp rel32）==")
for a,sz,mn,ops in INS:
    if mn in ('call','jmp') and ops in ('0x7597a0',):
        print("  %08x %-6s %s"%(a,mn,ops))
print("\n== D VQA 对象 [ebx] 写入（工厂体内 mov dword ptr [ebx], imm）==")
A,B=0x7c2590,0x7c2c60
for i in md.disasm(DATA[f2o(A):f2o(B)],A):
    if i.mnemonic=='mov' and i.op_str.startswith('dword ptr [ebx], ') and not '[' in i.op_str.split(', ')[1]:
        print("  %08x %-8s %-34s %s"%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print("\n== E 全 .text 中 mov dword ptr [reg], 0x7f6bf4 / 0x7f47d0 的写入点 ==")
for tgt in (0x7f6bf4,0x7f47d0):
    r=[(a,mn,ops) for a,sz,mn,ops in INS if mn=='mov' and ops.endswith(', 0x%x'%tgt) and ops.startswith('dword ptr [')]
    print("  %08x : %d 处 %s"%(tgt,len(r),['%08x %s'%(a,o) for a,mn,o in r[:10]]))
print("\n== F 正控：0x7c2d00 / 0x7c3750 到达 ==")
for tgt in (0x7c2d00,0x7c3750):
    r=[a for a,sz,mn,ops in INS if mn in ('call','jmp') and ops=='0x%x'%tgt]
    print("  %08x : %d 处 %s"%(tgt,len(r),['%08x'%x for x in r]))

# -*- coding: utf-8 -*-
"""R227 m24：0x7c2d00 的【基址对齐】指令流（从 0x401000 顺序扫描提取，避免中途起点错位），
输出 [0x7c2ea0,0x7c2f40) 与 [0x7c2fc0,0x7c3030) 两段以及全部 ret。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
def show(a0,a1,marks=()):
    for a,sz,mn,ops in INS:
        if a0<=a<a1:
            print("  %s %08x %-8s %-34s %s"%('=>' if a in marks else '  ',a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex()))
print("== A [0x7c2ea0,0x7c2f40) ==")
show(0x7c2ea0,0x7c2f40,{0x7c2f17,0x7c2f24,0x7c2f32})
print("\n== B [0x7c2fc0,0x7c3030) ==")
show(0x7c2fc0,0x7c3030,{0x7c3004,0x7c301c,0x7c302b})
print("\n== C 0x7c2d00 全部 ret（对齐口径）==")
for a,sz,mn,ops in INS:
    if 0x7c2d00<=a<0x7c30c0 and mn.startswith('ret'):
        print("  %08x %-6s %-6s %s"%(a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex()))
print("\n== D 0x7c2d00 的 [esp+N] 形参窗口（prologue 后 esp+0x10 = 第 1 个栈参）==")
for a,sz,mn,ops in INS:
    if 0x7c2d00<=a<0x7c30c0 and '[esp + 0x1' in ops:
        print("  %08x %-8s %-34s %s"%(a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex()))

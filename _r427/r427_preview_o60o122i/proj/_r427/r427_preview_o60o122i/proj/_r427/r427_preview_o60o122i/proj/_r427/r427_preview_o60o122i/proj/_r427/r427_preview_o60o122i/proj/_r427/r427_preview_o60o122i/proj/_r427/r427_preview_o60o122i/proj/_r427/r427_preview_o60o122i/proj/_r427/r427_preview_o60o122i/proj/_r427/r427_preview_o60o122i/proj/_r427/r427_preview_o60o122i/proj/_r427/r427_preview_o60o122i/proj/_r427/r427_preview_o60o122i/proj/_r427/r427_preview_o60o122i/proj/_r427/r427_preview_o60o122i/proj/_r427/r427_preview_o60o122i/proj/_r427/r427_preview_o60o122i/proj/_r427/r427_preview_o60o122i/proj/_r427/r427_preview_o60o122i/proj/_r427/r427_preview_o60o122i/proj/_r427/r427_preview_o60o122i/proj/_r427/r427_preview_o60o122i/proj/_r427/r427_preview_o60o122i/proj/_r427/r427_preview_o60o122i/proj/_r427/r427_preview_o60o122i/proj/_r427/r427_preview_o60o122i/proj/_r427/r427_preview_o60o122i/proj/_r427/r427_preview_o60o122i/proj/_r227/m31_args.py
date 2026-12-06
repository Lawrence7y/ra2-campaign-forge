# -*- coding: utf-8 -*-
"""R227 m31：0x7c2d00 的 5 个调用点实参个数（push 计数 / add esp,N）→ 判定 [esp+0x18] 是否真的是第 2 个栈参。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
for tgt in (0x759ac8,0x759b47,0x759d2a,0x759dde,0x759e34):
    print("== call @%08x 前后 =="%tgt)
    for a,sz,mn,ops in INS:
        if tgt-0x28<=a<tgt+0x20:
            print("  %s %08x %-8s %-30s %s"%('=>' if a==tgt else '  ',a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex()))
    print()

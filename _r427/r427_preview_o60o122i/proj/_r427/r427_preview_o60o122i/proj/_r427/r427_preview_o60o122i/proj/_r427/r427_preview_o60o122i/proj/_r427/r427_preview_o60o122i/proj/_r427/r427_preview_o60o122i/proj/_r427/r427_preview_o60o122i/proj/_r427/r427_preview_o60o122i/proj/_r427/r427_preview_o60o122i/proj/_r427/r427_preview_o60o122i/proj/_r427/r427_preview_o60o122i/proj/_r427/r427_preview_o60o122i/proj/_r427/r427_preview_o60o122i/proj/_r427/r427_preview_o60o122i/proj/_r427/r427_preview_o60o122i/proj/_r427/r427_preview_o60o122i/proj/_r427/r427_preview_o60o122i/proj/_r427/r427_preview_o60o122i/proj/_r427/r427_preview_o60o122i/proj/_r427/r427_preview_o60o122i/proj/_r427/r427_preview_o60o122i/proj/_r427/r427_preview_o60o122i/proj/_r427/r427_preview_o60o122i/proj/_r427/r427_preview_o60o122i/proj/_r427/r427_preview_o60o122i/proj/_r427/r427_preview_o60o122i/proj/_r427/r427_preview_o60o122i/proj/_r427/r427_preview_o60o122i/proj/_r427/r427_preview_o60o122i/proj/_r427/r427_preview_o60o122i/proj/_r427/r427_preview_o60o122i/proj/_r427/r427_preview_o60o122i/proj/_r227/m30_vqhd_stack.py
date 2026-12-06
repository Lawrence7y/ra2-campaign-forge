# -*- coding: utf-8 -*-
"""R227 m30：VQHD 键值块的确定性 —— (byte[obj+0xf2]<<8)|byte[obj+0xf3] 的两个字节在 0x7597a0
调用工厂前后是否已被写；以及 0x7597a0 体内对 esi+0xf2/f3 的任何写。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
print("== A 0x5bfbf9 调用点上下文（谁构造 0x7597a0 的 this）==")
for a,sz,mn,ops in INS:
    if 0x5bfbd0<=a<0x5bfc30:
        print("  %08x %-8s %-32s %s"%(a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex()))
print("\n== B 0x7597a0 体内是否写 esi+0xf2/f3（否 ⇒ 键完全来自文件头）==")
w=[(a,mn,ops) for a,sz,mn,ops in INS if 0x7597a0<=a<0x759804 and ('+ 0xf2]' in ops or '+ 0xf3]' in ops)]
print("   写/读点:",w)
print("\n== C 0x7597a0 体内对 obj+0x178 / obj+0x71 的读（工厂形参来源）==")
for a,sz,mn,ops in INS:
    if 0x7597a0<=a<0x759804 and ('0x178]' in ops or '+ 0x71]' in ops or '0x200]' in ops):
        print("  %08x %-8s %s"%(a,mn,ops))
print("\n== D 0x7597a0 全部 ret / 返回值 ==")
for a,sz,mn,ops in INS:
    if 0x7597a0<=a<0x759804 and mn.startswith('ret'):
        print("  %08x %-6s %s"%(a,mn,DATA[f2o(a):f2o(a)+sz].hex()))

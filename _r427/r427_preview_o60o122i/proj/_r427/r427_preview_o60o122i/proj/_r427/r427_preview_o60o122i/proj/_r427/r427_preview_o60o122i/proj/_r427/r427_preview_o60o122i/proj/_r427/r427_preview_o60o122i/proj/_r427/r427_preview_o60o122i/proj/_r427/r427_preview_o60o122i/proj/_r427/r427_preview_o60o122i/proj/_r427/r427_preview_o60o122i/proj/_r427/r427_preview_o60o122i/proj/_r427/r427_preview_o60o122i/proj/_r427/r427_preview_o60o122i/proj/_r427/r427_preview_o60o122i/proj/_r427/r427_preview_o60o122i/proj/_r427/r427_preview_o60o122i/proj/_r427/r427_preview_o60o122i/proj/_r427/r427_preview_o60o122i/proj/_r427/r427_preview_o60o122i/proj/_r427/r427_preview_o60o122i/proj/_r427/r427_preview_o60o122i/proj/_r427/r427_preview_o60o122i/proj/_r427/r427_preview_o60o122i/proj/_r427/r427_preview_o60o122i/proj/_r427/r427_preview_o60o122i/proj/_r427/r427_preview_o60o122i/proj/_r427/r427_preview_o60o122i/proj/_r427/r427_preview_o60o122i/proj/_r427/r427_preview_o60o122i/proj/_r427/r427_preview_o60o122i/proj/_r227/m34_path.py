# -*- coding: utf-8 -*-
"""R227 m34：0x7c2d00 的 push ebp 路径确认 + 0x763313 的写入形态 + 0x7ed9bc 双重用途（vftable 与 obj+0x1f0）。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, TEXT_VA0, TEXT_VA1
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
M={i[0]:(i[2],i[3]) for i in INS}
print("== A 0x7c2d8b..0x7c2ddc（push ebp 块）=")
for a,sz,mn,ops in INS:
    if 0x7c2d8b<=a<0x7c2ddc:
        print("  %08x %-8s %-32s %s"%(a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex()))
print("\n== B 0x7c2ddc..0x7c2ef5 内是否有 jcc 能绕过 push ebp 之后的路径直达 0x7c2ef1 ==")
# 0x7c2ef1 是 [esp+0x18] 使用点；若 push ebp 未执行则偏移应为 0x14（arg1=+0x14）
print("   0x7c2dc4 push ebp 是否被任何 jcc 跳过：找 0x7c2d8b..0x7c2dc4 之间的 jcc 目标 > 0x7c2dc4")
for a,sz,mn,ops in INS:
    if 0x7c2d8b<=a<0x7c2dc4 and mn.startswith('j'):
        print("     %08x %-6s %s"%(a,mn,ops))
print("\n== C 0x7632f0..0x763330（0x763313 上下文）==")
for a,sz,mn,ops in INS:
    if 0x7632f0<=a<0x763330:
        print("  %08x %-8s %-32s %s"%(a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex()))
print("\n== D 0x75ea20..0x75ea50 / 0x75ec8c..0x75ecb4（容器构造镜像）==")
for lo,hi in ((0x75ea20,0x75ea50),(0x75ec8c,0x75ecb4)):
    print("  --- [%08x,%08x) ---"%(lo,hi))
    for a,sz,mn,ops in INS:
        if lo<=a<hi: print("    %08x %-8s %-32s %s"%(a,mn,ops,DATA[f2o(a):f2o(a)+sz].hex()))
print("\n== E 0x7ed9bc 是否同时被用作 vftable（mov [reg],0x7ed9bc 的首字段形态）==")
for a,sz,mn,ops in INS:
    if mn=='mov' and ops.endswith(', 0x7ed9bc'):
        print("  %08x %s"%(a,ops))

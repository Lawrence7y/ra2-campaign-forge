# -*- coding: utf-8 -*-
"""R227 m5：obj+0xf2/0xf3 关键站点上下文（0x6f1300-0x6f17a0 共 6 站点；0x408095；0x6f07d9）。
含函数边界（仅在这些窗口内向前回溯到 ret+填充）。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
def dump(a0,a1,mark=()):
    code=DATA[f2o(a0):f2o(a1)]
    print("--- [%08x,%08x) ---"%(a0,a1))
    for i in md.disasm(code,a0):
        print("  %s %08x %-8s %-30s %s"%('=>' if i.address in mark else '  ',i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print("== A 0x6f07c0..0x6f0800（0x6f07d9/0x6f07df 双写 bl）==")
dump(0x6f07c0,0x6f0800,{0x6f07d9,0x6f07df})
print("\n== B 0x6f1350..0x6f13d0（0x6f1371 读/0x6f138b 写 f2/0x6f1391 读/0x6f13ab 写 f3）==")
dump(0x6f1350,0x6f13d0,{0x6f1371,0x6f138b,0x6f1391,0x6f13ab})
print("\n== C 0x6f1730..0x6f1790（0x6f1756/0x6f176a 双读）==")
dump(0x6f1730,0x6f1790,{0x6f1756,0x6f176a})
print("\n== D 0x408060..0x4080b0（0x408095 写 f3=0）==")
dump(0x408060,0x4080b0,{0x408095})

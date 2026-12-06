# -*- coding: utf-8 -*-
"""R227 m22：0x7c2d00 体内两处 call [esi+0x77c]（0x7c2f17 / 0x7c301c）的到达条件：
上游 test / 或运算逐条 + 前置 jcc 路径；以及 0x7c3750 内 call [esi+0x780] 的到达条件。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
def dump(a0,a1,mark=()):
    for i in md.disasm(DATA[f2o(a0):f2o(a1)],a0):
        print("  %s %08x %-8s %-34s %s"%('=>' if i.address in mark else '  ',i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print("== A 0x7c2ed0..0x7c2f40（第一处 call [esi+0x77c]@0x7c2f17）==")
dump(0x7c2ed0,0x7c2f40,{0x7c2f17})
print("\n== B 0x7c2fd0..0x7c3030（第二处 call [esi+0x77c]@0x7c301c）==")
dump(0x7c2fd0,0x7c3030,{0x7c301c})
print("\n== C 0x7c3790..0x7c37d8（call [esi+0x780]@0x7c37c7）==")
dump(0x7c3790,0x7c37d8,{0x7c37c7})
print("\n== D 全 .text 中对 [reg+0x77c] / [reg+0x780] 的 call/jmp ==")
code=DATA[f2o(0x401000):f2o(0x401000)+(0x7e038d-0x401000)]
for i in md.disasm(code,0x401000):
    if i.mnemonic in ('call','jmp') and ('[e' in i.op_str) and ('+ 0x77c]' in i.op_str or '+ 0x780]' in i.op_str):
        print("  %08x %-6s %-32s %s"%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))

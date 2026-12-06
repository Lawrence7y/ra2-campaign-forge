# -*- coding: utf-8 -*-
"""R227 m23：0x7c2d00 的 prologue 与 [esp+0x18] 形参映射（两处 call [esi+0x77c] 的开关位来源）。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
print("== A 0x7c2d00..0x7c2d80 ==")
for i in md.disasm(DATA[f2o(0x7c2d00):f2o(0x7c2d80)],0x7c2d00):
    print("  %08x %-8s %-34s %s"%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print("\n== B 0x7c2d00 体内引用 [esp+0x18] 的全部指令 ==")
A,B=0x7c2d00,0x7c30c0
for i in md.disasm(DATA[f2o(A):f2o(B)],A):
    if '[esp + 0x18]' in i.op_str or '[esp + 0x1c]' in i.op_str:
        print("  %08x %-8s %-34s %s"%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print("\n== C 该函数全部 ret ==")
for i in md.disasm(DATA[f2o(A):f2o(B)],A):
    if i.mnemonic.startswith('ret'):
        print("  %08x %-8s %s"%(i.address,i.mnemonic,i.bytes.hex()))

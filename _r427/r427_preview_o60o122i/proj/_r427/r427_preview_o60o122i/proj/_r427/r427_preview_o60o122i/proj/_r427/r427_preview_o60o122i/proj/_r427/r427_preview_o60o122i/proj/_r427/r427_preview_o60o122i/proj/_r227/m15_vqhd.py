# -*- coding: utf-8 -*-
"""R227 m15：VQHD 头落盘位置判定 —— lea esi,[ebx+0xe8] 之后的填充调用 + 头字段校验；
以及 0x7c3710 两调用点上下文（0x759996 / 0x759c78）。"""
import sys
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
def dump(a0,a1,mark=()):
    print("--- [%08x,%08x) ---"%(a0,a1))
    for i in md.disasm(DATA[f2o(a0):f2o(a1)],a0):
        print("  %s %08x %-8s %-36s %s"%('=>' if i.address in mark else '  ',i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print("== A 0x7c27e0..0x7c28b0（VQHD 头拷贝与字段校验）==")
dump(0x7c27e0,0x7c28b0,{0x7c280c,0x7c2813,0x7c2825,0x7c282b,0x7c2832,0x7c283a,0x7c2842,0x7c284b,0x7c2886,0x7c2890})
print("\n== B 0x759980..0x7599d0（getter 调用点 1）==")
dump(0x759980,0x7599d0,{0x759996})
print("\n== C 0x759c60..0x759cd0（getter 调用点 2）==")
dump(0x759c60,0x759cd0,{0x759c78})

#!/usr/bin/env python3
# R282 main: disassemble the two lea sites' enclosing functions and the slot-0 function 0x6d1770.
import sys
sys.path.insert(0,'_r279')
from common import B, sec_of
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def dump(start, n, label, backtrack=0x30):
    o=sec_of(start-backtrack)[1]
    print('=== %s : 0x%x (backtrack 0x%x) ==='%(label,start,backtrack))
    cnt=0
    for ins in md.disasm(B[o:o+n],start-backtrack):
        mark = '   <<<' if ins.address==start else ''
        print('  0x%x  %-24s %s %s%s'%(ins.address,ins.bytes.hex(' '),ins.mnemonic,ins.op_str,mark))
        cnt+=1
    return cnt
dump(0x6cfe30,0x70,'lea edi,[esi+0x5518] @0x6cfe30')
dump(0x6d0239,0x70,'lea eax,[esi+0x5518] @0x6d0239')
dump(0x6d1770,0x80,'slot0 fn 0x6d1770', backtrack=0)
dump(0x6d0260,0x60,'vtbl slot fn 0x6d0260', backtrack=0)

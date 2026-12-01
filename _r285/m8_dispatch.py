#!/usr/bin/env python3
# R285 m8: hotkey dispatch core 0x5fbb80..0x5fbdf0 - record lookup + command invocation.
import capstone,pefile
b=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE('ra2bench/gamemd.exe'); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
S,E=0x5fbb60,0x5fbe20
for i in md.disasm(b[off(S):off(E)],S):
    print(hex(i.address),i.mnemonic,i.op_str)

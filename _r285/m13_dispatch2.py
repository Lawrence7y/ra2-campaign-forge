#!/usr/bin/env python3
# R285 m13: top of hotkey dispatch 0x5fb320..0x5fb4f0 and the Execute call region 0x5fbd90..0x5fbe20.
import capstone,pefile
b=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE('ra2bench/gamemd.exe'); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
for S,E in ((0x5fb320,0x5fb400),(0x5fbd90,0x5fbe20)):
    print('=== %s..%s'%(hex(S),hex(E)))
    for i in md.disasm(b[off(S):off(E)],S): print('  ',hex(i.address),i.mnemonic,i.op_str)

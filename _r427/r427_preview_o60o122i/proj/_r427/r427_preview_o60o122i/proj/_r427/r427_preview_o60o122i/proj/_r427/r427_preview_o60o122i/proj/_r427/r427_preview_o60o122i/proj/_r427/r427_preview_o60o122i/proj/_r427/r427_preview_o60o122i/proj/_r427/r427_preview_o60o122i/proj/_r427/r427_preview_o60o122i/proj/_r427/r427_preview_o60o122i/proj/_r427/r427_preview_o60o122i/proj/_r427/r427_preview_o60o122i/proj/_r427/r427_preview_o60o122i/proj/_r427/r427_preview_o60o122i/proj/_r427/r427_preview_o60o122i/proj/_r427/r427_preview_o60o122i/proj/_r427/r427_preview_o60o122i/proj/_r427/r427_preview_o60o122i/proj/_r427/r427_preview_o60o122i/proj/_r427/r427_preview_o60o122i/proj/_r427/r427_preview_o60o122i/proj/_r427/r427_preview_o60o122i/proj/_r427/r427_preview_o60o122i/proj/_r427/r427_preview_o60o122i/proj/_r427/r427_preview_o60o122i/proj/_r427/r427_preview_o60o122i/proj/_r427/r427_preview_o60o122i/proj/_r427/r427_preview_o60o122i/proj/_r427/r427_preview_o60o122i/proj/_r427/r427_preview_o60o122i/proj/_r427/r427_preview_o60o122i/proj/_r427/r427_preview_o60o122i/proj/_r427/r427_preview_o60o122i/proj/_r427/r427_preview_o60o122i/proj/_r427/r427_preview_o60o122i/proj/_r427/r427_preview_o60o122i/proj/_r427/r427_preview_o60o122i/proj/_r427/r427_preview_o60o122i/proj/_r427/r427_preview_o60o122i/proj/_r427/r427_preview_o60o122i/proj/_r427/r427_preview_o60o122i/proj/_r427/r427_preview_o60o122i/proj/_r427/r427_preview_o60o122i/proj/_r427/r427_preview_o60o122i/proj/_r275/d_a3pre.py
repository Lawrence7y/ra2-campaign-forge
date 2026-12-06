#!/usr/bin/env python3
# R275-D A3: resolve pre-biased base registers for the two non-[esi] store forms - read only
import struct
exec(open('/home/t628/projects/ra2-campaign-forge/_r275/d_a12.py').read().split("print('\\n== A1 census")[0])
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32)
cols = scan_col(0x7f9594)
vt2col = {vt: v[0] for vt, v in scan_vt(cols).items()}

WIN = [
    ('InfantryClass ctor1 prologue: who sets eax before 0x517ad2', 0x517a00, 0x517ae6),
    ('BuildingClass ctor2 prologue: who sets ebp before 0x43ba00', 0x43b9d0, 0x43ba16),
    ('BuildingClass ctor3 0x43bcd0 window (mov [esi+4]) ', 0x43bce0, 0x43bd1a),
]
for label, lo, hi in WIN:
    print('\n== %s ==' % label)
    o = foff(lo)
    for ins in md.disasm(data[o:o + (hi - lo)], lo):
        ops = ins.op_str
        tag = ''
        if ', 0x' in ops:
            try:
                imm = int(ops.rsplit(', ', 1)[1], 16)
                if imm in vt2col:
                    tag = '   >>>> vtable 0x%06x COL+4=%d' % (imm, cols[vt2col[imm]][2])
            except ValueError:
                pass
        if ins.mnemonic in ('lea', 'mov') and ('eax' in ops or 'ebp' in ops or 'edi' in ops):
            if 'dword ptr' not in ops or 'ptr [esi' in ops or 'ptr [ecx' in ops:
                tag += '   [reg-setup?]'
        print('  0x%08x  %-22s %s %s%s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ops, tag))

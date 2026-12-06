#!/usr/bin/env python3
# R275-D A3 (constructors) + multi-COL family dump - read only, small windows only
import json, struct, collections
exec(open('/home/t628/projects/ra2-campaign-forge/_r275/d_a12.py').read().split("print('\\n== A1 census")[0])
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

cols = scan_col(0x7f9594)
vts = scan_vt(cols)

def col_of_vt(vt):
    b = rd32(vt - 4)
    return b if b in cols else None

print('== A3 helper: COL record view ==')
print('VT sample (vt_va -> (col_va, first_vfunc)):',
      [(hex(k), hex(v[0]), hex(v[1])) for k, v in list(vts.items())[:3]])

WINDOWS = {
    'AbstractClass': (0x410140, 0x4101e0),
    'BuildingClass': (0x43b6d0, 0x43b7a0),
    'InfantryClass': (0x517a80, 0x517b60),
}
md = Cs(CS_ARCH_X86, CS_MODE_32)
for cls, (lo, hi) in WINDOWS.items():
    o = foff(lo)
    code = data[o:o + (hi - lo)]
    print('\n== A3 disasm %s 0x%x..0x%x ==' % (cls, lo, hi))
    for ins in md.disasm(code, lo):
        mark = ''
        ops = ins.op_str
        if ins.mnemonic == 'mov' and ', ' in ops:
            try:
                a, b = ops.rsplit(', ', 1)
                if a.startswith('dword ptr [') and b.startswith('0x'):
                    imm = int(b, 16)
                    if imm - 4 in cols or imm in cols or imm in vts:
                        c = col_of_vt(imm) if imm in vts else None
                        if c:
                            mark = '   <-- writes vtable %s COL %s mdisp=%d tdname=%s' % (
                                hex(imm), hex(c), cols[c][2], cols[c][1])
                        else:
                            mark = '   <-- imm-4 COL? %s imm-in-COLs=%s' % (
                                cols.get(imm - 4), imm in cols)
            except Exception:
                pass
        print('  0x%08x  %-24s %s %s%s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ops, mark))

print('\n== A2 supplement: all 96 multi-COL families ==')
fam = collections.defaultdict(list)
for va in cols: fam[cols[va][1]].append(va)
backset = collections.defaultdict(list)
for vt, (c, first) in vts.items():
    backset[c].append(vt)
multi = {k: sorted(v) for k, v in fam.items() if len(v) > 1}
print('multi families:', len(multi))
for nm in sorted(multi, key=lambda k: multi[k][0]):
    print(' FAM %s  n=%d' % (nm, len(multi[nm])))
    for va in multi[nm]:
        print('    COL 0x%06x  +0=%#010x +4(mdisp)=%-6d +8(cdoff)=%-6d +c(td)=0x%06x  vts_pointing_here=%s' % (
            va, rd32(va), rd32(va + 4), rd32(va + 8), rd32(va + 0xc),
            [hex(x) for x in backset.get(va, [])]))

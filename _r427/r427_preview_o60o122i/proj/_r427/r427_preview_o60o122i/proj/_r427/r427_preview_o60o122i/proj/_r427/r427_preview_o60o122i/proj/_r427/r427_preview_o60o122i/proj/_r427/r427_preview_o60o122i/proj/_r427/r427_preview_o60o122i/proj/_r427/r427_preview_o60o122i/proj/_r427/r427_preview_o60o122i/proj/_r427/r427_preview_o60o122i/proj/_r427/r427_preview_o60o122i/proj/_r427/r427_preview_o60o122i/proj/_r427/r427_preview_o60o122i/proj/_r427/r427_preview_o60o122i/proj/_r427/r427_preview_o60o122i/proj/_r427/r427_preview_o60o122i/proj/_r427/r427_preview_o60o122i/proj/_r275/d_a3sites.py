#!/usr/bin/env python3
# R275-D A3: locate every instruction that stores a class-family vtable VA - read only
import json, struct, collections
exec(open('/home/t628/projects/ra2-campaign-forge/_r275/d_a12.py').read().split("print('\\n== A1 census")[0])
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

cols = scan_col(0x7f9594)
# vt -> col
vt2col = {vt: v[0] for vt, v in scan_vt(cols).items()}

fam = collections.defaultdict(list)   # raw COL name -> [vt_va]
for vt, c in vt2col.items():
    fam[cols[c][1]].append(vt)
for k in fam: fam[k].sort()

TARGETS = ['.?AVAbstractClass@@', '.?AVBuildingClass@@', '.?AVInfantryClass@@']
md = Cs(CS_ARCH_X86, CS_MODE_32)
TEXT_FO, TEXT_VA, TEXT_SZ = 0x1000, 0x401000, 0x3df38d

def find_store_sites(imm):
    """All instructions in .text whose encoding contains imm as the trailing imm32."""
    pat = struct.pack('<I', imm)
    out = []
    i = data.find(pat, TEXT_FO, TEXT_FO + TEXT_SZ)
    while i >= 0:
        va_imm = TEXT_VA + (i - TEXT_FO)
        # imm must be last operand: instruction end == va_imm+4; try start offsets 2..10 back
        for back in range(2, 11):
            st = i - back
            if st < TEXT_FO: continue
            sv = TEXT_VA + (st - TEXT_FO)
            code = data[st:st + back + 4]
            for ins in md.disasm(code, sv):
                if ins.address == sv and ins.address + ins.size == va_imm + 4:
                    ops = ins.op_str
                    if ops.endswith('0x%x' % imm) and ins.mnemonic in ('mov', 'c7'):
                        out.append((sv, ins.bytes.hex(), ins.mnemonic, ops))
                    elif ops.endswith('0x%x' % imm):
                        out.append((sv, ins.bytes.hex(), ins.mnemonic, ops))
                break
        i = data.find(pat, i + 1)
    return out

if __name__ == '__main__':
    for cls in TARGETS:
        print('\n== A3 %s : family vtables = %d ==' % (cls, len(fam.get(cls, []))))
        rows = []
        for vt in fam.get(cls, []):
            c = vt2col[vt]
            sites = find_store_sites(vt)
            rows.append((vt, c, cols[c][2], sites))
        for vt, c, mdisp, sites in rows:
            print('  vtable 0x%06x  COL 0x%06x  COL+4(mdisp)=%-6d  sites=%d' % (vt, c, mdisp, len(sites)))
            for sv, b, mn, ops in sites[:6]:
                imm = int(ops.rsplit(', ', 1)[1], 16)
                ma = ops.rsplit(', ', 1)[0]
                print('     0x%08x  %-22s %s %s' % (sv, b, mn, ops))
        if rows:
            lo = min(r[3][0][0] for r in rows if r[3])
            hi = max(r[3][0][0] for r in rows if r[3])
            print('  store-site span: 0x%x .. 0x%x' % (lo, hi))

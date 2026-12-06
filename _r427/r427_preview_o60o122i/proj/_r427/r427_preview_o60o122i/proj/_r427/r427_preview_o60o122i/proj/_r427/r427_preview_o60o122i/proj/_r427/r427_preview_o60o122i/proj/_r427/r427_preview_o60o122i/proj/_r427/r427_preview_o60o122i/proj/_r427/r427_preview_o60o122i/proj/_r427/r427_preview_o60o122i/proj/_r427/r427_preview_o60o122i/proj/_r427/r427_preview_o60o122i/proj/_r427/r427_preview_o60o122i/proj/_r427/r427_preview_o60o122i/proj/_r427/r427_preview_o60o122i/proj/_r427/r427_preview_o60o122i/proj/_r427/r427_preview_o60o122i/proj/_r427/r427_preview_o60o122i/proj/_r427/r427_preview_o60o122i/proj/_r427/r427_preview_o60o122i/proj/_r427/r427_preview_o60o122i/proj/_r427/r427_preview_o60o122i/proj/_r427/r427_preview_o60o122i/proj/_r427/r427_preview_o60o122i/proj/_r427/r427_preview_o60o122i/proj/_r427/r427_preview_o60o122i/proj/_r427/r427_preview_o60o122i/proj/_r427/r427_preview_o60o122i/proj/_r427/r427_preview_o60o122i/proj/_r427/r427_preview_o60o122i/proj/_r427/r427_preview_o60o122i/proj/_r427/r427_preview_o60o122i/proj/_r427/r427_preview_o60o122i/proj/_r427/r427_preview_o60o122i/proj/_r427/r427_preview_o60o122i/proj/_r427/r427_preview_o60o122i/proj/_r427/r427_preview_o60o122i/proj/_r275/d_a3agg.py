#!/usr/bin/env python3
# R275-D A3 aggregate: displacement-vs-COL+4 over ALL multi-COL families - read only
import struct, collections
exec(open('/home/t628/projects/ra2-campaign-forge/_r275/d_a12.py').read().split("print('\\n== A1 census")[0])
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

cols = scan_col(0x7f9594)
vt2col = {vt: v[0] for vt, v in scan_vt(cols).items()}
fam = collections.defaultdict(list)
for vt, c in vt2col.items():
    fam[cols[c][1]].append(vt)

print('== ebp provenance before 0x43ba00 ==')
o = foff(0x43b940)
for ins in md.disasm(data[o:o + 0xc0], 0x43b940):
    ops = ins.op_str
    if 'ebp' in ops or ins.mnemonic == 'lea' or ', 0x7e3' in ops:
        print('  0x%08x  %-20s %s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ops))

print('\n== A3 aggregate over all multi-COL families ==')
M32 = 0xffffffff
def sites_for(vt):
    """imm32 occurrences in .text that decode as a complete instr ending at imm+4."""
    pat = struct.pack('<I', vt)
    res = []
    i = data.find(pat, 0x1000, 0x1000 + 0x3df38d)
    while i >= 0:
        for back in range(2, 12):
            st = i - back
            if st < 0x1000: continue
            sv = 0x401000 + (st - 0x1000)
            for ins in md.disasm(data[st:st + back + 4], sv):
                if ins.address == sv and ins.address + ins.size == sv + back + 4:
                    o0 = ins.operands[0]
                    if o0.type == 3:  # X86_OP_MEM
                        disp = o0.mem.disp & M32
                        base = ins.reg_name(o0.mem.base)
                        res.append((sv, ins.mnemonic, ins.op_str, base, disp))
                break
        i = data.find(pat, i + 1)
    return res

stat = collections.Counter()
detail_rows = []
for cls in fam:
    if len(fam[cls]) < 2:
        continue
    for vt in sorted(fam[cls]):
        c = vt2col[vt]; md_ = cols[c][2]
        for sv, mn, ops, base, disp in sites_for(vt):
            if md_ == 0:
                key = 'mdisp0 fine' if disp == 0 else 'mdisp0 but disp=%d' % disp
            else:
                key = 'disp==mdisp' if disp == md_ else ('disp+mdisp==4' if disp + md_ == 4 else 'other')
            stat[(key, base)] += 1
            if key.startswith('other') or key.startswith('mdisp0 but'):
                detail_rows.append((cls, hex(vt), hex(c), md_, hex(sv), base, disp, ops))
print('multi-COL families:', sum(1 for v in fam.values() if len(v) > 1))
for k, v in stat.most_common(20):
    print('  %-24s base=%-4s count=%d' % (k[0], k[1], v))
print('  anomalies:', len(detail_rows))
for r in detail_rows[:8]:
    print('   ', r)

print('\n== A3 aggregate: single-COL families (should be disp 0) ==')
st2 = collections.Counter()
for cls in fam:
    if len(fam[cls]) != 1: continue
    vt = fam[cls][0]; c = vt2col[vt]
    for sv, mn, ops, base, disp in sites_for(vt):
        st2[(disp, base)] += 1
print('  (disp, base) top:', st2.most_common(8))

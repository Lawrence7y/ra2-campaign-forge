#!/usr/bin/env python3
# R275-D A3: lea pre-bias form inspection + .data contribution check - read only
import struct, collections
exec(open('/home/t628/projects/ra2-campaign-forge/_r275/d_a12.py').read().split("print('\\n== A1 census")[0])
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32)
cols = scan_col(0x7f9594)
vt2col = {vt: v[0] for vt, v in scan_vt(cols).items()}

WIN = [
    ('AbstractClass ctor head 0x410170', 0x410170, 0x4101b7),
    ('BuildingClass ctor head 0x43b700', 0x43b700, 0x43b740),
    ('InfantryClass ctor head 0x517ab0', 0x517ab0, 0x517ae6),
    ('BuildingClass 2nd ctor 0x43b9e0', 0x43b9e0, 0x43ba20),
    ('InfantryClass 2nd ctor 0x517d80', 0x517d80, 0x517dc0),
]
for label, lo, hi in WIN:
    o = foff(lo)
    print('\n== %s ==' % label)
    for ins in md.disasm(data[o:o + (hi - lo)], lo):
        ops = ins.op_str
        tag = ''
        if ', 0x' in ops:
            imm = int(ops.rsplit(', ', 1)[1], 16)
            if imm in vt2col:
                c = vt2col[imm]
                tag = '   >>>> vtable 0x%06x COL 0x%06x COL+4=%d  (%s)' % (imm, c, cols[c][2], cols[c][1])
        if ins.mnemonic == 'lea':
            tag += '   [pre-bias]'
        print('  0x%08x  %-20s %s %s%s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ops, tag))

print('\n== where do COL / VT live (raw-backed only) ==')
cnt = collections.Counter()
for c in cols: cnt['COL ' + ('rdata' if c < 0x812000 else 'data')] += 1
print(dict(cnt))
print('.data raw window: VA 0x812000..0x81e000 (rawsize 0x6c000); scan limited to that.')
print('.data vsize 0x367be4 -> VA beyond 0x81e000 has no file bytes, unscannable.')

# independent check of A3 relation over ALL store sites of family vtables
print('\n== A3 aggregate: for every vtable VA in the COL scan, all .text store sites ==')
fam = collections.defaultdict(list)
for vt, c in vt2col.items(): fam[cols[c][1]].append(vt)
ok = bad = 0
badrows = []
for cls in ('.?AVAbstractClass@@', '.?AVBuildingClass@@', '.?AVInfantryClass@@'):
    for vt in sorted(fam[cls]):
        c = vt2col[vt]; mdisp = cols[c][2]
        pat = struct.pack('<I', vt)
        i = data.find(pat, 0x1000, 0x1000 + 0x3df38d)
        n = 0
        while i >= 0:
            n += 1; i = data.find(pat, i + 1)
        print('  %s vtable 0x%06x COL+4=%d : %d imm32 occurrences in .text' % (cls, vt, mdisp, n))

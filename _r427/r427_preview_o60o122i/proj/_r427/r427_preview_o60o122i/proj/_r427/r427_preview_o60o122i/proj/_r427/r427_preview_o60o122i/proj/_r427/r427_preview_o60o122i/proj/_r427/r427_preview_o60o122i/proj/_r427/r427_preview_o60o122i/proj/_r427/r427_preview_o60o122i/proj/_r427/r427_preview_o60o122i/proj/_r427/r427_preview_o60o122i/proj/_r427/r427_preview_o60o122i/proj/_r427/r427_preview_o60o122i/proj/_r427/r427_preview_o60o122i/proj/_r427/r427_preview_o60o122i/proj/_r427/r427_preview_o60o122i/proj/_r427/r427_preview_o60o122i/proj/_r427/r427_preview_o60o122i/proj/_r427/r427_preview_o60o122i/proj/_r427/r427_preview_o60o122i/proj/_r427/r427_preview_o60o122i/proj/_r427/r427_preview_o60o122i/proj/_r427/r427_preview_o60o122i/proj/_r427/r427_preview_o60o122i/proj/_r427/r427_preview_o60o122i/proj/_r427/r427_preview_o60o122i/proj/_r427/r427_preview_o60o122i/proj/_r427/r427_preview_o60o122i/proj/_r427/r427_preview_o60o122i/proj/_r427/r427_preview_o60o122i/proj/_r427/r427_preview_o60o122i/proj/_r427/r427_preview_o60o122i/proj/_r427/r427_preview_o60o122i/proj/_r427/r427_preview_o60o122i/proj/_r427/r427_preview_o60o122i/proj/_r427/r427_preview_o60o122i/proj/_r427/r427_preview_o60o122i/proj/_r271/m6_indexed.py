#!/usr/bin/env python3
# R271 m6: FIX the absolute-only operand blind spot.
# Scan ALL memory operands regardless of base/index and record disp values in .data range.
# Goal 1: find indexed access to ctor table base 0x812000 (e.g. [eax*4+0x812000]).
# Goal 2: find indexed access into the unit slot window (array-style consumers).
import collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
IB, TEXT_VA = 0x400000, 0x401000
TABLE_VA = 0x812000
DLO, DHI = 0x812000, 0x87e000
WIN_LO, WIN_HI = 0x887000, 0xb79000

pe = pefile.PE(SAMPLE, fast_load=True)
secs = {s.Name.decode('latin1').rstrip('\x00'): s for s in pe.sections}
ts = secs['.text']
with open(SAMPLE, 'rb') as f:
    f.seek(ts.PointerToRawData); TEXT = f.read(ts.SizeOfRawData)
TEND = TEXT_VA + len(TEXT)
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True

def scan_full():
    start, chunk = TEXT_VA, 0x10000
    while start < TEND:
        blob = TEXT[start-IB-ts.VirtualAddress: start-IB-ts.VirtualAddress+chunk]
        last = None
        for ins in md.disasm(blob, start):
            last = ins; yield ins
        nxt = (last.address + last.size) if last else start + chunk
        start = max(nxt, start + 1)

indexed = []      # (addr, disp, base, index, scale, text)
for ins in scan_full():
    for o in ins.operands:
        if o.type == X86_OP_MEM and o.mem.index != 0:
            d = o.mem.disp & 0xffffffff
            if DLO <= d < DHI or WIN_LO <= d < WIN_HI:
                indexed.append((ins.address, d, ins.reg_name(o.mem.base) if o.mem.base else '-',
                                ins.reg_name(o.mem.index), o.mem.scale, ins.mnemonic + ' ' + ins.op_str))
print('INDEXED_DATA_ACCESS', len(indexed))
c = collections.Counter(x[1] for x in indexed)
print('DISTINCT_DISPS', len(c))
print('--- disps near table base 0x812000 ---')
for d in sorted(c):
    if abs(d - TABLE_VA) <= 0x1000:
        for x in [y for y in indexed if y[1] == d]:
            print('  IDX %x disp=%x n=%d %s' % (x[0], d, c[d], x[5]))
print('--- top 15 indexed disps ---')
for d, n in c.most_common(15):
    ex = [y for y in indexed if y[1] == d][0]
    print('  disp=%x n=%d eg %x %s' % (d, n, ex[0], ex[5]))
with open(BASE + '/_r271/m6_indexed.tsv', 'w') as f:
    for x in indexed:
        f.write('%x\t%x\t%s\t%s\t%d\t%s\n' % x)
print('WROTE m6_indexed.tsv')

#!/usr/bin/env python3
# R271 m14: CONFIRM the table-driven consumer found at 0x7cbed3 (_initterm-style).
# V1 dump the two ranges pushed and their exact byte boundaries vs the 3944-entry table
# V2 find every call site of 0x7cbed3 and the arguments (begin,end) at each
# V3 find the enclosing function of the 0x7cbdc9..0x7cbdd3 pushes and its callers
# V4 verify end pointer 0x815da4 == table end (exclusive) and 0x815da8/0x815dbc = dtor range
# V5 control: a random .data range pushed the same way should be rarer / different
import struct, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
IB, TEXT_VA = 0x400000, 0x401000
pe = pefile.PE(SAMPLE)
secs = [(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress+IB, s.Misc_VirtualSize,
         s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
data = open(SAMPLE, 'rb').read()
D = {n: (v, rs, pr) for n, v, vs, rs, pr in secs}
ts = D['.text']; ds = D['.data']
def rd(va, n):
    for nm, v, vs, rs, pr in secs:
        if v <= va < v+rs:
            o = pr+(va-v); return data[o:o+n]
    return b''
def u32(va): return struct.unpack('<I', rd(va, 4))[0]

ENTRIES = list(struct.unpack_from('<%dI' % ((0x815da0-0x812000)//4+1), data, ds[2]))[1:]
print('V4 table: n=%d first=%08x last=%08x last+4=%08x' %
      (len(ENTRIES), ENTRIES[0], ENTRIES[-1], ENTRIES[-1]+4))
print('V4 [0x815da4]=%08x [0x815da8]=%08x [0x815dac]=%08x [0x815dbc]=%08x' %
      (u32(0x815da4), u32(0x815da8), u32(0x815dac), u32(0x815dbc)))
print('V4 end-exclusive pushed = 0x815da4 == last+4 ?', ENTRIES[-1]+4 == 0x815da4)
d2 = [u32(a) for a in range(0x815da8, 0x815dbc, 4)]
print('V4 dtor range [0x815da8,0x815dbc):', [hex(x) for x in d2])

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
TEND = ts[0]+ts[1]
def scan():
    pos = TEXT_VA
    while pos < TEND:
        blob = data[ts[2]+(pos-ts[0]): ts[2]+(pos-ts[0])+0x10000]
        got, last = False, None
        for ins in md.disasm(blob, pos):
            got = True; last = ins.address+ins.size
            yield ins
        pos = last if got else pos+1

print('V2 call sites of 0x7cbed3 / 0x7cbdba-enclosing fn:')
calls = []
for ins in scan():
    if ins.mnemonic == 'call' and ins.operands and ins.operands[0].type == 2:
        t = ins.operands[0].imm & 0xffffffff
        if t == 0x7cbed3:
            calls.append(ins.address)
print('  CALL_0x7cbed3 count=%d sites=%s' % (len(calls), [hex(x) for x in calls]))

print('V3 pushes of exact table boundaries anywhere in .text:')
pairs = collections.Counter()
for ins in scan():
    if ins.mnemonic == 'push' and ins.operands and ins.operands[0].type == 2:
        v = ins.operands[0].imm & 0xffffffff
        if v in (0x812000, 0x815da4, 0x815da8, 0x815dbc):
            pairs[v] += 1
            print('   PUSH %08x at %x' % (v, ins.address))
print('  hist', {hex(k): v for k, v in pairs.items()})

print('V1 verify the declared ctor array byte span: 0x812000..0x815da4 = %d bytes = %d dwords' %
      (0x815da4-0x812000, (0x815da4-0x812000)//4))
print('   entries==3944 ?', (0x815da4-0x812000)//4 == 3944)

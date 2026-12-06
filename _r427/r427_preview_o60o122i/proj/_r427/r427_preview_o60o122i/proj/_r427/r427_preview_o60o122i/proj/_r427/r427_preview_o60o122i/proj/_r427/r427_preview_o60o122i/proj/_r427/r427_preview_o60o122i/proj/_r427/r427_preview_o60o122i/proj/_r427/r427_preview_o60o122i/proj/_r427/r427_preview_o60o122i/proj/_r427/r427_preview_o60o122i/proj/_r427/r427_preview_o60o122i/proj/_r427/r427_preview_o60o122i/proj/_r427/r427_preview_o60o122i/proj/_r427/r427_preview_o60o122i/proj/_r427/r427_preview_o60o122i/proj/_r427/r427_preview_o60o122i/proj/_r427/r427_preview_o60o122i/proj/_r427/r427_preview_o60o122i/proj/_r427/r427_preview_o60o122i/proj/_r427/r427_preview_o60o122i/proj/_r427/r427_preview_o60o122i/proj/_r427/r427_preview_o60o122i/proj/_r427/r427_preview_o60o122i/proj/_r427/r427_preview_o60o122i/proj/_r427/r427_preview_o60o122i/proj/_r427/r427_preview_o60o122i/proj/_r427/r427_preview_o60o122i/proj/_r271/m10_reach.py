#!/usr/bin/env python3
# R271 m10: decisive reachability test for the 3944-entry ctor table at 0x812000.
# T1 whole-image dword census of the 3944 entry address values (who holds them?)
# T2 same for the table base 0x812000 / any address in [0x812000,0x815da4]
# T3 .text: direct call/jmp/imm to any entry (resumable full scan)
# T4 base relocations covering the table region
# T5 controls: positive control = a known-referenced .text address (an entry that IS used
#    by adjacent structure?) and the entry block's own internal calls.
import struct, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
IB, TEXT_VA = 0x400000, 0x401000
TLO, THI = 0x812000, 0x815da8

pe = pefile.PE(SAMPLE)
secs = [(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress + IB, s.Misc_VirtualSize,
         s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
data = open(SAMPLE, 'rb').read()
ds = [s for s in secs if s[0] == '.data'][0]
ts = [s for s in secs if s[0] == '.text'][0]

n_ = (0x815da0 - 0x812000)//4 + 1
ENTRIES = list(struct.unpack_from('<%dI' % n_, data, ds[4]))[1:]
print('ENTRIES', len(ENTRIES))
ESET = set(ENTRIES)
print('UNIQUE_ENTRY_VALUES', len(ESET))

# T1/T2: census of dwords over the whole image
holder = collections.Counter()
by_section = collections.defaultdict(list)
for nm, v, vs, rs, pr in secs:
    blob = data[pr:pr+rs]
    for i in range(0, len(blob)-3, 4):
        d = struct.unpack_from('<I', blob, i)[0]
        if d in ESET:
            holder[nm] += 1
            by_section[nm].append((v+i, d))
print('T1 entry-address dword holders by section:', dict(holder))
in_tbl = sum(1 for a, d in by_section['.data'] if TLO <= a < THI)
print('T1 holders inside the table itself:', in_tbl,
      '| outside:', {k: len(v) - (in_tbl if k == '.data' else 0) for k, v in by_section.items()})
out = [(a, d) for k, v in by_section.items() if k != '.data' for a, d in v]
out += [(a, d) for a, d in by_section['.data'] if not (TLO <= a < THI)]
print('T1 TOTAL entry-address holders OUTSIDE the table:', len(out))
for a, d in out[:20]:
    print('   HOLDER %08x -> %08x' % (a, d))

# T2: any dword pointing anywhere into the table
ptr = collections.Counter(); ptrs = []
for nm, v, vs, rs, pr in secs:
    blob = data[pr:pr+rs]
    for i in range(0, len(blob)-3, 4):
        d = struct.unpack_from('<I', blob, i)[0]
        if TLO <= d < THI:
            ptr[nm] += 1
            if not (nm == '.data' and TLO <= (v+i) < THI):
                ptrs.append((v+i, d))
print('T2 table-region pointers by section:', dict(ptr), '| outside table:', len(ptrs), ptrs[:10])

# T3: code refs to entries
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
TEND = ts[1] + ts[3]
def scan():
    pos = TEXT_VA
    blobby = data
    while pos < TEND:
        off = ts[4] + (pos - ts[1])
        blob = blobby[off:off+0x10000]
        got, last = False, None
        for ins in md.disasm(blob, pos):
            got = True; last = ins.address + ins.size
            yield ins
        pos = last if got else pos + 1
code_refs = []; n = 0
for ins in scan():
    n += 1
    for o in ins.operands:
        if o.type == X86_OP_IMM and (o.imm & 0xffffffff) in ESET:
            code_refs.append((ins.address, ins.mnemonic, o.imm & 0xffffffff, ins.op_str))
        elif o.type == X86_OP_MEM and TLO <= (o.mem.disp & 0xffffffff) < THI:
            code_refs.append((ins.address, ins.mnemonic, o.mem.disp & 0xffffffff, ins.op_str))
print('T3 insns', n, 'CODE_REFS_TO_ENTRIES_OR_TABLE', len(code_refs))
for r in code_refs[:20]:
    print('   CREF %x %s %x %s' % r)

# T4 relocations
near = []
try:
    for r in pe.DIRECTORY_ENTRY_BASERELOC:
        for e in r.entries:
            va = e.rva + IB
            if TLO <= va < THI:
                near.append((va, e.type))
except Exception as ex:
    print('relocs err', ex)
print('T4 relocs into table region:', len(near), near[:6])

# T5 control: a definitely-referenced text address (main entry) to validate the method
main = pe.OPTIONAL_HEADER.AddressOfEntryPoint + IB
cnt_main = 0
for nm, v, vs, rs, pr in secs:
    blob = data[pr:pr+rs]
    for i in range(0, len(blob)-3, 4):
        if struct.unpack_from('<I', blob, i)[0] == main:
            cnt_main += 1
print('T5 positive control: dword holders of entrypoint %08x = %d' % (main, cnt_main))

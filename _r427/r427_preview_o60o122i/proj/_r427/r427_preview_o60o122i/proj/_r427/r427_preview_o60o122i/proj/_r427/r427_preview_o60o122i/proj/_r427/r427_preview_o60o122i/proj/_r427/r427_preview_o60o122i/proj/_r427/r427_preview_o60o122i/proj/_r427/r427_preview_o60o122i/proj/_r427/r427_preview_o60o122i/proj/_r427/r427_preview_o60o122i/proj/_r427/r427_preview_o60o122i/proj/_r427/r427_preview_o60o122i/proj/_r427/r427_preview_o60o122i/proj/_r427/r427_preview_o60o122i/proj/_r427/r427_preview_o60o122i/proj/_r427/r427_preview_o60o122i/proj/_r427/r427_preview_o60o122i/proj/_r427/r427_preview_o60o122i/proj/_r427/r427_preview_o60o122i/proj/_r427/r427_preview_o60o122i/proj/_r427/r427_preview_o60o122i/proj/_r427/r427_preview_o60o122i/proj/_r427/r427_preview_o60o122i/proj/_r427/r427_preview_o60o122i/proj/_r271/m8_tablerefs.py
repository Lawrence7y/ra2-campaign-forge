#!/usr/bin/env python3
# R271 m8: with a TRUE resumable scan, find every reference to the ctor table region
# [0x812000,0x816000): as imm32, as absolute disp, and as indexed disp (base+index*scale+disp).
# Also: who calls the 3944 entry addresses (direct call/jmp to an entry, or indirect).
import collections, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
IB, TEXT_VA = 0x400000, 0x401000
TLO, THI = 0x812000, 0x816000          # ctor table + padding
DLO, DHI = 0x812000, 0x87e000

pe = pefile.PE(SAMPLE, fast_load=True)
secs = {s.Name.decode('latin1').rstrip('\x00'): s for s in pe.sections}
ts, ds = secs['.text'], secs['.data']
with open(SAMPLE, 'rb') as f:
    f.seek(ts.PointerToRawData); TEXT = f.read(ts.SizeOfRawData)
TEND = TEXT_VA + len(TEXT)
tva = ts.VirtualAddress
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True

n_ = (0x815da0 - 0x812000)//4 + 1
DATA = open(SAMPLE, 'rb').read()
ENTRIES = list(struct.unpack_from('<%dI' % n_, DATA, ds.PointerToRawData))[1:]
ESET = set(ENTRIES)
print('ENTRIES', len(ENTRIES))

def scan():
    pos, skips, n = TEXT_VA, 0, 0
    while pos < TEND:
        blob = TEXT[pos-IB-tva: pos-IB-tva+0x10000]
        got, lastend = False, None
        for ins in md.disasm(blob, pos):
            got = True; lastend = ins.address + ins.size; n += 1
            yield ins
        if not got:
            skips += 1; pos += 1
        else:
            pos = lastend
    print('SCAN insns=%d skips=%d' % (n, skips))

trefs, indexed, entry_calls = [], [], []
for ins in scan():
    a = ins.address
    for o in ins.operands:
        if o.type == X86_OP_IMM:
            v = o.imm & 0xffffffff
            if TLO <= v < THI: trefs.append((a, 'imm', v, ins.mnemonic, ins.op_str))
            if v in ESET: entry_calls.append((a, 'imm', v, ins.mnemonic, ins.op_str))
        elif o.type == X86_OP_MEM:
            d = o.mem.disp & 0xffffffff
            if TLO <= d < THI:
                kind = 'abs' if (o.mem.base == 0 and o.mem.index == 0) else 'indexed'
                trefs.append((a, kind, d, ins.mnemonic, ins.op_str))
                if kind == 'indexed': indexed.append((a, d, ins.mnemonic, ins.op_str))
            elif o.mem.base == 0 and o.mem.index != 0 and DLO <= d < DHI:
                indexed.append((a, d, ins.mnemonic, ins.op_str))

print('TABLE_REGION_REFS', len(trefs))
for r in trefs[:60]:
    print('  TREF %x %s %x %s %s' % r)
print('TABLE_INDEXED', len(indexed))
for r in indexed[:40]:
    print('  TIDX %x disp=%x %s %s' % r)
print('ENTRY_ADDR_REFS', len(entry_calls))
byaddr = collections.Counter(r[3] for r in entry_calls)
print('ENTRY_REF_MNEMONIC', dict(byaddr))
for r in entry_calls[:40]:
    print('  ECALL %x %s %x %s %s' % r)

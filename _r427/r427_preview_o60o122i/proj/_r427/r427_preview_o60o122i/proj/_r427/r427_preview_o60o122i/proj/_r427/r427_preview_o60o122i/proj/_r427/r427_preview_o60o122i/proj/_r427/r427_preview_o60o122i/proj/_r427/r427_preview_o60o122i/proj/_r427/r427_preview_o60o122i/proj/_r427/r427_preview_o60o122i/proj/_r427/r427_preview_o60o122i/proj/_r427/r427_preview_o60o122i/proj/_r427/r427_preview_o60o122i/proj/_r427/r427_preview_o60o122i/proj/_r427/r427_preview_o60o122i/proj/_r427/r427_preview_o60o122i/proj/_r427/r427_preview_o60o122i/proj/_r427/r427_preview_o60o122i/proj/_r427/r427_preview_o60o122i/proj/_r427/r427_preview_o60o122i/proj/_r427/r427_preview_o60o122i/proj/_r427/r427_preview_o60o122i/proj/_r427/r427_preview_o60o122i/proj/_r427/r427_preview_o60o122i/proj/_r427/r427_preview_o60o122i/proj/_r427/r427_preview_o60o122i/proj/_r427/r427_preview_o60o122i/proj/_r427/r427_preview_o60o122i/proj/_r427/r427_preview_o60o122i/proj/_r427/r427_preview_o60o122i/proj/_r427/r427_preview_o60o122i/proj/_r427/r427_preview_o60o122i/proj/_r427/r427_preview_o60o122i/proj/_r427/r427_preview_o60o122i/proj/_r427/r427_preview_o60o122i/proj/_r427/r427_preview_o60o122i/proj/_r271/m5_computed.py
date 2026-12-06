#!/usr/bin/env python3
# R271 m5: (1) who references the ctor table base 0x812000 (positive control R271-A N2);
# (2) computed-pointer consumers: mov/lea reg,imm32 with imm32 inside the unit slot window,
#     then within 8 insns a [reg(+disp)] memory access => array-style consumer;
# (3) check for stride arithmetic (128/144/1048) on such registers.
import collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
IB, TEXT_VA = 0x400000, 0x401000
DATA_LO, DATA_HI = 0x7e1000, 0xc00000
TABLE_VA = 0x812000
WIN_LO, WIN_HI = 0x887000, 0xb79000   # unit slot window (m2: 0x87e190..0xb78120), padded

pe = pefile.PE(SAMPLE, fast_load=True)
secs = {s.Name.decode('latin1').rstrip('\x00'): s for s in pe.sections}
ts = secs['.text']
with open(SAMPLE, 'rb') as f:
    f.seek(ts.PointerToRawData); TEXT = f.read(ts.SizeOfRawData)
TSTART = TEXT_VA
TEND = TEXT_VA + len(TEXT)
va2t = lambda va: TEXT[va-IB-ts.VirtualAddress:] if 0 <= va-IB-ts.VirtualAddress < len(TEXT) else b''

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True

def scan_full():
    """yield insns over whole .text, chunked + resumable"""
    start, chunk = TSTART, 0x10000
    while start < TEND:
        off = start - IB - ts.VirtualAddress
        blob = TEXT[off:off+chunk]
        last = None
        for ins in md.disasm(blob, start):
            last = ins
            yield ins
        nxt = (last.address + last.size) if last else start + chunk
        if nxt <= start:
            nxt = start + 1
        start = nxt

# ---------- pass 1: collect everything we need in one traversal ----------
tbl_refs = []          # refs to 0x812000 (imm32 / lea / mem disp)
slotbase = []          # (addr, reg, imm) mov/lea reg,imm in slot window
x87_st = ('fst', 'fstp', 'fist', 'fistp', 'fbstp', 'fisttp')
adds = []              # (addr, reg, imm) add/sub reg, imm
insn_count = 0

for ins in scan_full():
    insn_count += 1
    a = ins.address
    mn = ins.mnemonic
    for k, o in enumerate(ins.operands):
        if o.type == X86_OP_IMM:
            v = o.imm & 0xffffffff
            if v == TABLE_VA:
                tbl_refs.append((a, mn, ins.op_str, k))
        elif o.type == X86_OP_MEM and o.mem.base == 0 and o.mem.index == 0:
            if (o.mem.disp & 0xffffffff) == TABLE_VA:
                tbl_refs.append((a, mn, ins.op_str, k))
    if mn in ('mov', 'lea') and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG \
       and ins.operands[1].type == X86_OP_IMM:
        imm = ins.operands[1].imm & 0xffffffff
        if WIN_LO <= imm < WIN_HI:
            slotbase.append((a, ins.reg_name(ins.operands[0].reg), imm, ins.op_str))
    if mn in ('add', 'sub') and len(ins.operands) == 2 and ins.operands[0].type == X86_OP_REG \
       and ins.operands[1].type == X86_OP_IMM:
        adds.append((a, ins.reg_name(ins.operands[0].reg), ins.operands[1].imm & 0xffffffff))

print('INSN_COUNT', insn_count)
print('TABLE_BASE_REFS', len(tbl_refs))
for r in tbl_refs:
    print('  TBLREF %x %s %s' % (r[0], r[1], r[2]))
print('SLOT_WINDOW_BASE_LOADERS', len(slotbase))
for s in slotbase[:40]:
    print('  SBASE %x reg=%s imm=%x %s' % (s[0], s[1], s[2], s[3]))
print('ADDSUB_REG_IMM', len(adds))

# ---------- pass 2: for each loader, look ahead 8 insns for [reg+disp] access ----------
print('--- computed-pointer consumption ---')
consumers = []
for a, reg, imm, txt in slotbase:
    code = va2t(a + 0)[:64]
    seq = []
    for ins in md.disasm(code, a):
        seq.append(ins)
        if len(seq) > 9:
            break
    hit = None
    for ins in seq[1:9]:
        for o in ins.operands:
            if o.type == X86_OP_MEM and ins.reg_name(o.mem.base) == reg:
                hit = (ins.address, ins.mnemonic, ins.op_str, o.mem.disp)
                break
        if hit:
            break
    if hit:
        consumers.append((a, imm, reg, hit))
        print('  CONSUME loader %x imm=%x reg=%s -> %x %s %s' % (a, imm, reg, hit[0], hit[1], hit[2]))
print('COMPUTED_PTR_CONSUMERS', len(consumers))
with open(BASE + '/_r271/m5_consumers.tsv', 'w') as f:
    for a, imm, reg, hit in consumers:
        f.write('%x\t%x\t%s\t%x\t%s\t%s\n' % (a, imm, reg, hit[0], hit[1], hit[2]))

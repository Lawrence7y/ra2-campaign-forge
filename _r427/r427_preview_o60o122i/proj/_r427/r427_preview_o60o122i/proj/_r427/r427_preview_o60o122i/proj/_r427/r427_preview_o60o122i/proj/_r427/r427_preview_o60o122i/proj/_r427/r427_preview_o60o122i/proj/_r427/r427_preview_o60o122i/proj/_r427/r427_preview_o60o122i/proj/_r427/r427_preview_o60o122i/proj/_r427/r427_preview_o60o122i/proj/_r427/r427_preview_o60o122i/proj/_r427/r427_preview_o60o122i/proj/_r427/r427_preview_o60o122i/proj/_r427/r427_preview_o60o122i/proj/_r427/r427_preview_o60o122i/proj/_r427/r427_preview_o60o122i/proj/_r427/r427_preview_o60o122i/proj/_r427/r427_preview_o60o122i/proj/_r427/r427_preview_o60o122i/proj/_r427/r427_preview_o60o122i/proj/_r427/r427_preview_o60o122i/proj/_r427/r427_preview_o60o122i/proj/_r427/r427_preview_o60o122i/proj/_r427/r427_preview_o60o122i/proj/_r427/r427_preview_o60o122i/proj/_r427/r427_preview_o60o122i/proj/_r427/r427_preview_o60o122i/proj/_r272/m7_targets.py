#!/usr/bin/env python3
# R272 m7: the IAT cells hold LOCAL .text addresses (0x40f828..0x411064, 258 distinct).
# Two mutually exclusive readings:
#  (R1) the cells were redirected to locally-generated WRAPPER functions (a detour),
#  (R2) the cells hold ordinary jump thunks and the 0x40f8xx code is unrelated CRT code.
# Decisive observation: disassemble each target and test whether it (a) is preceded by
# 0xCC/0x90 padding (=> a function start), (b) contains a call/jmp through *another*
# IAT cell, (c) has the same prologue family as its neighbours.
# Also resolve the 7 ctor-table overlaps found in m5 and check the 258-function span.
import struct, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
S = 'ra2bench/gamemd.exe'
IB = 0x400000
pe = pefile.PE(S, fast_load=True)
D = open(S, 'rb').read()
secs = [(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress+IB, s.Misc_VirtualSize,
         s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
def rd(va, n):
    for nm, v, vs, rs, pr in secs:
        if v <= va < v+rs:
            o = pr+(va-v); return D[o:o+n]
    return b''
def u32(va):
    b = rd(va, 4)
    return struct.unpack('<I', b)[0] if len(b) == 4 else None
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

IAT = []
for base, n in ((0x7e10d0, 162), (0x7e1394, 96)):
    for i in range(n):
        IAT.append((base+4*i, u32(base+4*i)))
print('# IAT cells=%d distinct targets=%d' % (len(IAT), len(set(v for _, v in IAT))))
tg = sorted(set(v for _, v in IAT))
print('# target span %08x..%08x = %d bytes, %d functions => avg %d bytes/fn' %
      (tg[0], tg[-1], tg[-1]-tg[0], len(tg), (tg[-1]-tg[0])//len(tg)))
print('# all targets inside one contiguous run of the target list?',
      [b-a for a, b in zip(tg, tg[1:])][:10], 'max gap', max(b-a for a, b in zip(tg, tg[1:])))

# --- (a) function-start test: what precedes each target
def prevpad(va):
    b = rd(va-6, 6)
    if b == b'\xcc'*6: return 'cc6'
    if b[:3] == b'\xcc\xcc\xcc': return 'cc3'
    if b[:2] == b'\xcc\xcc': return 'cc2'
    if b[-2:] == b'\xcc\xcc' and len(b) == 6: return 'cc2adj'
    if b.count(0x90) >= 3: return 'nop3+'
    return 'other'
c = collections.Counter(prevpad(v) for v in tg)
print('# preceding bytes of the 258 targets:', dict(c))

# --- (b) do targets reference IAT cells?
cells = set(a for a, _ in IAT)
def body(va, limit=160):
    out = []
    pos = va
    blob = rd(va, limit)
    for ins in md.disasm(blob, va):
        out.append(ins)
        if ins.mnemonic in ('ret', 'jmp') and ins.address > va: break
        if len(out) > 40: break
    return out

callcell = jmpcell = 0
samples = []
for va in tg:
    ins = body(va)
    hit = False
    for i in ins:
        for op in i.operands:
            if op.type == 3:   # X86_OP_MEM
                if op.mem.base == 0 and op.mem.index == 0 and (op.mem.disp & 0xffffffff) in cells:
                    hit = True
                    if i.mnemonic in ('call',): callcell += 1
                    elif i.mnemonic in ('jmp',): jmpcell += 1
    if hit: samples.append(va)
print('# targets whose body touches an IAT cell: %d (call %d / jmp %d)' % (len(samples), callcell, jmpcell))
print('#   first samples:', [hex(x) for x in samples[:8]])

# --- (c) prologue families
fam = collections.Counter()
for va in tg:
    b = rd(va, 4)
    fam[b[:3].hex()] += 1
print('# top prologue 3-byte prefixes:', fam.most_common(10))

# --- full disassembly of 3 representative targets
for va in (0x40fbb6, 0x40f828, 0x411044):
    print('# --- disasm %08x (cell value for %s) ---' % (va, 'VirtualProtect' if va == 0x40fbb6 else ''))
    pos, n = va, 0
    for ins in md.disasm(rd(va, 96), va):
        print('   %08x %-8s %s' % (ins.address, ins.mnemonic, ins.op_str))
        pos = ins.address + ins.size; n += 1
        if n > 22: break
    print('   next bytes after %x: %s' % (pos, rd(pos, 12).hex()))

# --- 7 ctor-table overlaps
entries = list(struct.unpack('<3944I', rd(0x812004, 3944*4)))
idx = {v: i for i, v in enumerate(entries)}
print('# ctor-table overlap resolution')
over = []
for cell, v in IAT:
    if v in idx:
        over.append((cell, v, idx[v]))
print('   overlapping cells: %d' % len(over))
for cell, v, i in over:
    b = rd(v, 8)
    print('     cell=%08x target=%08x ctor_index=%4d ctor_addr=%08x bytes=%s' %
          (cell, v, i, 0x812004+4*i, b.hex()))
# is the ctor table itself pointed to by these targets? (i.e. do the wrappers reference 0x812000)
print('# do targets reference the ctor table 0x812004..0x815da4?')
ref = 0
for va in tg:
    for i in body(va):
        for op in i.operands:
            if op.type == 3 and op.mem.base == 0 and op.mem.index == 0:
                d = op.mem.disp & 0xffffffff
                if 0x812000 <= d < 0x815da4:
                    ref += 1
                    if ref < 4: print('   %08x %s %s' % (i.address, i.mnemonic, i.op_str))
print('   refs found:', ref)

# --- where does the 258-function block start/end (nearest cc padding)
print('# boundary scan around the 258-function block')
for probe in (tg[0]-0x20, tg[-1]+0x20):
    print('   %08x: %s' % (probe, rd(probe, 32).hex()))

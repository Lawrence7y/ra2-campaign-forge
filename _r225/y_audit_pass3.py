#!/usr/bin/env python3
# R225-AUDIT pass3: whole-section branch scan (incl. rel8), all 0x77c/0x780 sites,
# sibling-slot contrast, E1 stragglers.
import hashlib, re, struct
from collections import deque, Counter
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

PATH = 'ra2bench/gamemd.exe'
EXP = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
raw = open(PATH, 'rb').read()
assert hashlib.sha256(raw).hexdigest() == EXP
pe = pefile.PE(PATH, fast_load=True); IB = pe.OPTIONAL_HEADER.ImageBase
SEC = [(s.Name.rstrip(b'\0').decode(), IB+s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TXT_VA, TXT_OFF, TXT_SZ = 0x401000, 0x1000, 0x3e0000
tx = raw[TXT_OFF:TXT_OFF+TXT_SZ]
md = Cs(CS_ARCH_X86, CS_MODE_32)
def sp(s): return s.replace(' ', '')
OUT = []
def P(s=''): OUT.append(s)

P('=== G1: branch scan over EVERY section (not just .text), rel32 + rel8 ===')
T_A = [0x7bea40, 0x7bf140]
T_B = [0x7bf0b0, 0x7bf190, 0x7bf230]
SIB = [0x7c3d60, 0x7c3eb0, 0x7c6fc8, 0x7c39c0, 0x7c6dd6, 0x7c4b80, 0x7c4f90,
       0x7c4730, 0x7c6e94, 0x7c4260, 0x7c43a0, 0x7c6d40, 0x7c57d0, 0x7c53a0, 0x7bf220]
hits = {t: [] for t in T_A+T_B+SIB}
tots = Counter()
for (nm, va, off, sz) in SEC:
    blob = raw[off:off+sz]; n = len(blob)
    for i in range(n):
        b = blob[i]
        src = va + i
        if b in (0xe8, 0xe9):
            if i+5 > n: continue
            rel = struct.unpack_from('<i', blob, i+4)[0]
            dst = src + 5 + rel
            tots[nm+':e8e9'] += 1
            if dst in hits: hits[dst].append((src, nm, 'rel32', hex(b)))
        elif b == 0x0f and i+6 <= n and 0x80 <= blob[i+1] <= 0x8f:
            rel = struct.unpack_from('<i', blob, i+2)[0]
            dst = src + 6 + rel
            tots[nm+':0f8x'] += 1
            if dst in hits: hits[dst].append((src, nm, 'rel32', '0f%02x' % blob[i+1]))
        elif b == 0xeb or (0x70 <= b <= 0x7f) or (0xe0 <= b <= 0xe3):
            if i+2 > n: continue
            rel = struct.unpack_from('<b', blob, i+1)[0]
            dst = src + 2 + rel
            tots[nm+':rel8'] += 1
            if dst in hits: hits[dst].append((src, nm, 'rel8', hex(b)))
P('  branch-byte counts per section: %s' % dict(tots))
P('  -- A-slot targets (0x77c lineage):')
for t in T_A: P('    0x%08x -> %d %s' % (t, len(hits[t]), hits[t]))
P('  -- B-slot targets (0x780 lineage):')
for t in T_B: P('    0x%08x -> %d %s' % (t, len(hits[t]), hits[t]))
P('  -- CONTRAST, sibling 0x784/0x788 targets:')
for t in SIB: P('    0x%08x -> %d %s' % (t, len(hits[t]), hits[t][:4]))

P('')
P('=== G2: every memory-operand site touching +0x77c / +0x780 (reads included) ===')
R77C = re.compile(r'\+0x77c(?![\da-f])')
R780 = re.compile(r'\+0x780(?![\da-f])')
n = len(tx); CH = 0x10000
found = []
for base in range(0, n, CH):
    chunk = tx[base:base+CH]; cbase = TXT_VA+base; end = cbase+len(chunk); a = cbase
    while a < end:
        rel = a-cbase; got = False
        for (addr, size, mnem, ops) in md.disasm_lite(chunk[rel:], a):
            got = True
            o = sp(ops)
            if R77C.search(o) or R780.search(o):
                found.append((addr, mnem, o))
            a = addr+size
        if not got or a < end:
            if a < end: a += 1
for x in found: P('  0x%08x %-7s %s' % x)
P('  total = %d' % len(found))

P('')
P('=== G3: E1 follow-up window at 0x7c372e (16 insns) ===')
off = TXT_OFF + (0x7c372e - TXT_VA)
for ins in md.disasm(raw[off:off+72], 0x7c372e, count=16):
    P('  0x%08x %-7s %s' % (ins.address, ins.mnemonic, sp(ins.op_str)))

P('')
P('=== G4: the sibling pair is actually invoked: context 0x7be9e0-0x7bea40 ===')
off = TXT_OFF + (0x7be9e0 - TXT_VA)
for ins in md.disasm(raw[off:off+0x60], 0x7be9e0):
    P('  0x%08x %-7s %s' % (ins.address, ins.mnemonic, sp(ins.op_str)))
P('  --- writer side 0x7c3210-0x7c3270 ---')
off = TXT_OFF + (0x7c3210 - TXT_VA)
for ins in md.disasm(raw[off:off+0x60], 0x7c3210):
    P('  0x%08x %-7s %s' % (ins.address, ins.mnemonic, sp(ins.op_str)))

P('')
P('=== G5: 0x6660xx block start (is it a ctor of which class?) ===')
off = TXT_OFF + (0x666050 - TXT_VA)
for ins in md.disasm(raw[off:off+0x60], 0x666050):
    P('  0x%08x %-7s %s' % (ins.address, ins.mnemonic, sp(ins.op_str)))
P('  --- and what reads [x+0x734] (the 0x7e4dd8 stored there) ---')

print('\n'.join(OUT))

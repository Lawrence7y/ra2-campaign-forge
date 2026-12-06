#!/usr/bin/env python3
# R272 m9: decide what the 258 pre-load IAT cell values (0x40f828..0x411064) ARE.
# Candidate explanations to separate:
#  E1 they are function ENTRY points (=> real import stubs / wrappers)
#  E2 they are mid-function addresses (=> junk filler written by whatever patched the IAT)
#  E3 they are the CRT static-init region addresses (=> coincidence with ctor table entries)
# Observations used:
#  O1 fraction of targets that are direct-call destinations anywhere in .text
#  O2 fraction of targets that are instruction boundaries when disassembling from the
#     nearest preceding direct-call destination / ctor entry (candidate function starts)
#  O3 how many of the 3944 ctor entries lie inside [0x40f828,0x411064]
#  O4 target byte-shape census (nop padding, prologue families)
import struct, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
S = 'ra2bench/gamemd.exe'
IB = 0x400000
pe = pefile.PE(S, fast_load=True)
D = open(S, 'rb').read()
secs = [(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress+IB, s.Misc_VirtualSize,
         s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
ts = [s for s in secs if s[0] == '.text'][0]
TVA, TRAW, TRS = ts[1], ts[4], ts[3]
def rd(va, n):
    for nm, v, vs, rs, pr in secs:
        if v <= va < v+rs:
            o = pr+(va-v); return D[o:o+n]
    return b''
def u32(va):
    b = rd(va, 4)
    return struct.unpack('<I', b)[0] if len(b) == 4 else None

TGT = [u32(0x7e10d0+4*i) for i in range(162)] + [u32(0x7e1394+4*i) for i in range(96)]
TGT = [t for t in TGT if t]
print('# targets=%d distinct=%d min=%08x max=%08x' % (len(TGT), len(set(TGT)), min(TGT), max(TGT)))

# ---- lite scan: all direct call/jmp destinations --------------------------
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
mdd = Cs(CS_ARCH_X86, CS_MODE_32)
calldst = set(); jmpdst = set(); n = 0
pos = TVA
while pos < TVA+TRS:
    blob = D[TRAW+pos-TVA: TRAW+pos-TVA+0x10000]
    got, last = False, None
    for ins in mdd.disasm_lite(blob, pos):
        addr, size, mn, ops = ins
        got = True; last = addr+size; n += 1
        if mn in ('call', 'jmp') and ops.startswith('0x'):
            try: t = int(ops.split(',')[0], 16)
            except Exception: t = None
            if t is not None:
                (calldst if mn == 'call' else jmpdst).add(t)
    if not got: pos += 1
    else: pos = last
print('# lite scan insns=%d distinct call dests=%d jmp dests=%d' % (n, len(calldst), len(jmpdst)))

# O1
incall = [t for t in TGT if t in calldst]
injmp = [t for t in TGT if t in jmpdst]
print('# O1 targets that are direct-call destinations: %d/%d = %.1f%%' %
      (len(incall), len(TGT), 100.0*len(incall)/len(TGT)))
print('#    targets that are jmp destinations: %d/%d' % (len(injmp), len(TGT)))
print('#    (control) random sample of 258 .text addresses at same alignment:')
import random
random.seed(272)
rand = [TVA+4*random.randrange((TRS-16)//4) for _ in range(258)]
print('#      random addrs in call-dst set: %d/258 = %.1f%%' %
      (sum(1 for a in rand if a in calldst), 100.0*sum(1 for a in rand if a in calldst)/258))

# O2: nearest candidate start <= target, does linear disasm land on target?
cand = sorted(calldst | jmpdst)
import bisect
def lands(start, target):
    if target-start > 400: return None
    o = TRAW + start - TVA
    for ins in md.disasm(D[o:o+target-start+16], start):
        if ins.address == target: return True
        if ins.address > target: return False
    return False
ok = bad = nocand = 0
gaps = []
for t in TGT:
    i = bisect.bisect_right(cand, t)-1
    if i < 0: nocand += 1; continue
    s = cand[i]
    if s == t: ok += 1; gaps.append(0); continue
    r = lands(s, t)
    if r: ok += 1; gaps.append(t-s)
    elif r is None: nocand += 1
    else: bad += 1
print('# O2 boundary test from nearest call/jmp destination: land=%d miss=%d no-cand=%d' % (ok, bad, nocand))
if gaps:
    print('#    offset distribution (target - enclosing cand): %s' % collections.Counter(gaps).most_common(10))

# O3 ctor entries inside the region
entries = list(struct.unpack('<3944I', rd(0x812004, 3944*4)))
eset = set(entries)
lo, hi = min(TGT), max(TGT)
inside = [e for e in entries if lo <= e <= hi]
print('# O3 region [%08x,%08x] = %d bytes; ctor entries inside: %d' % (lo, hi, hi-lo, len(inside)))
print('#    of the 258 targets, members of ctor table: %d' % sum(1 for t in TGT if t in eset))
# density: ctor entries per 1000 bytes elsewhere
dens_in = len(inside)*1000.0/(hi-lo)
dens_all = len(entries)*1000.0/(entries[-1]-entries[0])
print('#    density inside=%.2f entries/KB vs overall=%.2f entries/KB' % (dens_in, dens_all))

# O4 byte shape
shp = collections.Counter()
for t in TGT:
    b = rd(t, 3)
    if b == b'\x90\x90\x90': shp['nop3'] += 1
    elif b[:1] in (b'\xcc',): shp['int3'] += 1
    elif b[:2] == b'\x55\x8b': shp['push ebp/mov'] += 1
    elif b[:1] == b'\x8b': shp['mov'] += 1
    elif b[:1] in (b'\xe8', b'\xe9'): shp['call/jmp'] += 1
    else: shp['other'] += 1
print('# O4 target byte shape:', dict(shp))
print('#    exact first-3-byte tally top8:', collections.Counter(rd(t, 3).hex() for t in TGT).most_common(8))

# O5: does any of the 258 target bytes equal the bytes at the corresponding
#     .data copy?  (identical by construction - skip)  Instead: is the whole
#     [0x40f828,0x411064] region free of 0xCC padding?
blob = rd(lo, hi-lo)
print('# O5 region 0xCC bytes: %d of %d ; 0x90 bytes: %d' % (blob.count(0xcc), len(blob), blob.count(0x90)))
print('#    region boundaries: bytes before %08x: %s ; after %08x: %s' %
      (lo, rd(lo-16, 16).hex(), hi, rd(hi, 16).hex()))

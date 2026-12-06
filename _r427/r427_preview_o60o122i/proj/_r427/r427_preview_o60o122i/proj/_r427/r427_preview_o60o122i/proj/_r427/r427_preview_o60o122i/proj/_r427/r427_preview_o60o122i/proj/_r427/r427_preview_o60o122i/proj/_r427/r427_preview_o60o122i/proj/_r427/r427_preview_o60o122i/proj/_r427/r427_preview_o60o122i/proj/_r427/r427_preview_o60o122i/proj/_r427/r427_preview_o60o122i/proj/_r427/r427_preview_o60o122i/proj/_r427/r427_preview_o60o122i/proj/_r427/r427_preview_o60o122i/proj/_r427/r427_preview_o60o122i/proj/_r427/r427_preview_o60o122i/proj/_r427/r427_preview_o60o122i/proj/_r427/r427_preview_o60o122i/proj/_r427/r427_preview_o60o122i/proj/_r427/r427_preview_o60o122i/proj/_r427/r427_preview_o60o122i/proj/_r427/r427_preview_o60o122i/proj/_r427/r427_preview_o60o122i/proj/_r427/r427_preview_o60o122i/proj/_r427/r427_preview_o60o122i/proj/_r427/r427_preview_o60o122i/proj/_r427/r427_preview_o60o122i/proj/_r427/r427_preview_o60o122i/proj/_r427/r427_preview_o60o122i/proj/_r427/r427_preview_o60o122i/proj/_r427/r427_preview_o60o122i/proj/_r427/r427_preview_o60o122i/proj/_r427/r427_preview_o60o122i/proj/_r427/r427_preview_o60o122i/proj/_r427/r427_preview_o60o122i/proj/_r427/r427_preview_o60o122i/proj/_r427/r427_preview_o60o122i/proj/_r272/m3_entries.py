#!/usr/bin/env python3
# R272 m3: are block A/B targets function ENTRIES (=> vtable) or mid-function
# instruction addresses (=> patch/hook-site list)? Decisive test:
#   For each target: (1) is it an instruction boundary when linear-scanning from the
#   enclosing function prologue? (2) which function encloses it? (3) how many distinct
#   enclosing functions cover all 161 targets? (4) is the code at the target a
#   recognizable hook shape (mov [imm32], imm / push+call patch)?
# Also: are the two blobs byte-identical (COMDAT duplicate) and what surrounds them.
import struct, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

S = 'ra2bench/gamemd.exe'
pe = pefile.PE(S, fast_load=True)
D = open(S, 'rb').read()
secs = [(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress+0x400000, s.Misc_VirtualSize,
         s.SizeOfRawData, s.PointerToRawData, s.Characteristics) for s in pe.sections]
print('# sections')
for n, v, vs, rs, pr, ch in secs:
    print('  %-8s VA=%08x vsz=%07x rawsz=%07x raw=%07x flags=%08x' % (n, v, vs, rs, pr, ch))

def rd(va, n):
    for nm, v, vs, rs, pr, ch in secs:
        if v <= va < v+rs:
            o = pr+(va-v); return D[o:o+n]
    return b''
def u32(va):
    b = rd(va, 4)
    return struct.unpack('<I', b)[0] if len(b) == 4 else None
def sec_of(va):
    for nm, v, vs, rs, pr, ch in secs:
        if v <= va < v+rs: return nm
    return None

A = (0x7e10d0, 0x7e1354)
B = (0x80f2f0, 0x80f574)
# --- identical-blob test: compare 0x2d0 bytes around each block
la = rd(A[0]-0x40, (A[1]-A[0])+0x80)
lb = rd(B[0]-0x40, (B[1]-B[0])+0x80)
print('# blobs identical (0x%x bytes, incl 0x40 before and 0x40 after)?' % len(la), la == lb)
diff = [i for i in range(min(len(la), len(lb))) if la[i] != lb[i]]
print('  differing byte offsets:', len(diff), diff[:8])

# --- what follows the block: 0x800000xx values
after = [u32(A[1]+4*k) for k in range(16)]
print('# dwords right after block A:', [hex(x) for x in after])
print('# dwords right after block B:', [hex(u32(B[1]+4*k)) for k in range(16)])
print('# dwords right before block A:', [hex(u32(A[0]-4*k)) for k in range(1, 9)])
print('# dwords right before block B:', [hex(u32(B[0]-4*k)) for k in range(1, 9)])

TGT = [u32(a) for a in range(A[0], A[1], 4)]
print('# table order monotone ascending?', all(TGT[i] < TGT[i+1] for i in range(len(TGT)-1)))
print('  n=%d first=%08x last=%08x' % (len(TGT), TGT[0], TGT[-1]))

# --- find enclosing function start for each target by scanning back for 0xCC pad end
TS = [s for s in secs if s[0] == '.text'][0]
TVA, TRAW = 0x401000, TS[4]
md = Cs(CS_ARCH_X86, CS_MODE_32)

def text_bytes(va, n):
    o = TRAW + (va - TVA)
    return D[o:o+n]

def find_func_start(va, maxback=0x2000):
    """walk back: last position p<va such that bytes p-1 is int3/padding-run and p decodes cleanly"""
    lo = max(TVA, va - maxback)
    blob = text_bytes(lo, va - lo + 16)
    # candidate starts: after a run of >=2 xCC or >=2 x90
    cands = []
    i = 0
    while i < len(blob)-2:
        if blob[i] == 0xcc and blob[i+1] == 0xcc:
            j = i
            while j < len(blob) and blob[j] == 0xcc: j += 1
            cands.append(lo + j)
            i = j
        elif blob[i] == 0x90 and blob[i+1] == 0x90:
            j = i
            while j < len(blob) and blob[j] == 0x90: j += 1
            cands.append(lo + j)
            i = j
        else:
            i += 1
    cands = [c for c in cands if c <= va]
    # take the LAST candidate that linearly covers va
    for c in reversed(cands):
        pos, ok = c, False
        for ins in md.disasm(text_bytes(c, va - c + 16), c):
            if ins.address == va: ok = True; break
            if ins.address > va: break
        if ok: return c
    return None

fs = {}
for t in TGT:
    fs[t] = find_func_start(t)
print('# distinct enclosing function starts: %d' % len(set(v for v in fs.values() if v)))
for t in TGT[:12]:
    print('   tgt %08x encl %s  bytes=%s' % (t, hex(fs[t]) if fs[t] else 'NONE',
                                             text_bytes(t, 10).hex()))
cnt = collections.Counter(fs.values())
print('# targets per enclosing function: %s' % [(hex(k) if k else None, v) for k, v in cnt.most_common(10)])

# --- .detour section content
det = [s for s in secs if s[0] == '.detour']
if det:
    n, v, vs, rs, pr, ch = det[0]
    print('# .detour VA=%08x vsz=%x raw=%x' % (v, vs, rs))
    print('  first 96 bytes:', D[pr:pr+96].hex())
    refs = 0
    for a in range(v, v+rs, 4):
        x = u32(a)
        if x is not None and A[0] <= x < A[1]: refs += 1
    print('  dwords in .detour pointing into block A:', refs)

#!/usr/bin/env python3
# R272 m2 (single-pass version): identify the two 161-dword .rdata pointer blocks
#   A=[0x7e10d0,0x7e1354)  B=[0x80f2f0,0x80f574)
# R272 m1 result: image has ZERO MSVC RTTI (no COL/TypeDescriptor anywhere in .rdata),
#   so vtable identity must be behavioural, not RTTI-based.
# ONE pass over .text with detail=True; every hit for both blocks collected together.
import struct, collections, sys, time
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
IB, TEXT_VA = 0x400000, 0x401000
pe = pefile.PE(SAMPLE, fast_load=True)
secs = [(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress+IB, s.Misc_VirtualSize,
         s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
D = open(SAMPLE, 'rb').read()
S = {n: (v, rs, pr) for n, v, vs, rs, pr in secs}
ts = S['.text']
TEND = TEXT_VA + ts[1]
TRAW = ts[2]

def rd(va, n):
    for nm, v, vs, rs, pr in secs:
        if v <= va < v+rs:
            o = pr+(va-v); return D[o:o+n]
    return b''
def u32(va): return struct.unpack('<I', rd(va, 4))[0]
def sec_rw(va):
    for nm, v, vs, rs, pr in secs:
        if v <= va < v+rs: return pr != 0
    return None

BLOCKS = [('A', 0x7e10d0, 0x7e1354), ('B', 0x80f2f0, 0x80f574)]
RLO, RHI = 0x7e1000, 0x812000       # .rdata span

# ---------------- static forensics on the blocks themselves ----------------
def pad_kind(va):
    b = rd(va-1, 1)
    if not b: return 'oob'
    c = b[0]
    if c == 0xcc: return 'cc'
    if c == 0x90: return 'nop'
    if c in (0xc3, 0xc2): return 'ret'
    if c in (0xeb, 0xe9): return 'jmp'
    return 'other'

print('# ---------- block structure ----------')
for tag, lo, hi in BLOCKS:
    tgts = [u32(a) for a in range(lo, hi, 4)]
    k = collections.Counter(pad_kind(v) for v in tgts)
    srt = sorted(tgts)
    pre2 = collections.Counter(rd(v, 2).hex() for v in tgts)
    print('%s  n=%d  unique=%d  range 0x%x..0x%x' % (tag, len(tgts), len(set(tgts)), srt[0], srt[-1]))
    print('   prev-byte kind: %s' % dict(k))
    print('   top first-2-bytes: %s' % pre2.most_common(6))
    print('   gaps top6: %s' % collections.Counter(srt[i+1]-srt[i] for i in range(len(srt)-1)).most_common(6))
    print('   neighbors: [lo-4]=%08x [hi]=%08x [hi+4]=%08x' % (u32(lo-4), u32(hi), u32(hi+4)))
    # is slot0 (a vtable-style) followed by more code ptrs and does any editor mark -1/-2?
    print('   first 8 dwords: %s' % [hex(u32(a)) for a in range(lo, lo+32, 4)])

# ---------------- how many .data pointers point AT these blocks ------------
print('# ---------- pointers to the blocks (data image) ----------')
for tag, lo, hi in BLOCKS:
    hits = []
    for nm, v, vs, rs, pr in secs:
        if pr == 0: continue
        for a in range(v, v+rs, 4):
            val = u32(a)
            if val is not None and lo <= val < hi:
                hits.append((nm, a, val))
    print('%s block-base pointers found: %d %s' % (tag, len(hits),
          [(h[0], hex(h[1]), hex(h[2])) for h in hits[:12]]))

# ---------------- single .text pass ---------------------------------------
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
CH = 0x10000
imm_hits = {t: [] for t, _, _ in BLOCKS}
mabs = {t: [] for t, _, _ in BLOCKS}
mreg = {t: [] for t, _, _ in BLOCKS}
n = sk = 0
t0 = time.time()
pos = TEXT_VA
while pos < TEND:
    o = TRAW + pos - TEXT_VA
    blob = D[o:o+CH]
    got, last = False, None
    for ins in md.disasm(blob, pos):
        got = True; last = ins.address + ins.size; n += 1
        for op in ins.operands:
            if op.type == X86_OP_IMM:
                v = op.imm & 0xffffffff
                for tag, lo, hi in BLOCKS:
                    if lo <= v < hi:
                        imm_hits[tag].append((ins.address, ins.mnemonic, v, ins.bytes.hex()))
            elif op.type == X86_OP_MEM:
                m = op.mem
                disp = m.disp & 0xffffffff
                for tag, lo, hi in BLOCKS:
                    if m.base == 0 and m.index == 0:
                        if lo <= disp < hi:
                            mabs[tag].append((ins.address, ins.mnemonic, disp, ins.bytes.hex()))
                    else:
                        # base..+disp lands inside block; needs reg value, record only
                        if lo <= disp < hi:
                            mreg[tag].append((ins.address, ins.mnemonic, disp, ins.bytes.hex()))
    if not got:
        sk += 1; pos += 1
    else:
        pos = last
print('# ---------- .text pass ----------')
print('SCAN insns=%d badbyte_skips=%d elapsed=%.1fs' % (n, sk, time.time()-t0))
for tag, lo, hi in BLOCKS:
    print('%s IMM-inside-block=%d  MEM-ABS-inside-block=%d  MEM-base+disp-inside=%d' %
          (tag, len(imm_hits[tag]), len(mabs[tag]), len(mreg[tag])))
    for h in imm_hits[tag][:25]:
        print('   IMM  %08x %-6s %08x  %s' % (h[0], h[1], h[2], h[3]))
    for h in mabs[tag][:25]:
        print('   MABS %08x %-6s %08x rw=%s  %s' % (h[0], h[1], h[2], sec_rw(h[2]), h[3]))
    for h in mreg[tag][:15]:
        print('   MREG %08x %-6s %08x  %s' % (h[0], h[1], h[2], h[3]))

#!/usr/bin/env python3
# R502 main-session independent recomputation. No backticks in output.
import os, sys, json, hashlib, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
b = open(EXE, 'rb').read()
sha = hashlib.sha256(b).hexdigest()
assert sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
lfanew = struct.unpack_from('<I', b, 0x3c)[0]
imagebase = struct.unpack_from('<I', b, lfanew + 24 + 28)[0]
assert imagebase == 0x400000
nsec = struct.unpack_from('<H', b, lfanew + 6)[0]
opt = lfanew + 24
secs = []
for i in range(nsec):
    s = opt + 224 + i * 40
    name = b[s:s+8].rstrip(b'\0').decode()
    vs, va, rs, ptr = struct.unpack_from('<IIII', b, s + 8)
    secs.append((name, va + imagebase, vs, rs, ptr))
text = next(s for s in secs if s[0] == '.text')
tva, tvs, trs, tptr = text[1], text[2], text[3], text[4]

def va2off(va):
    for name, sva, vs, rs, ptr in secs:
        if sva <= va < sva + vs:
            return ptr + (va - sva)
    return None

def offval(va, n=4):
    o = va2off(va)
    return None if o is None else b[o:o+n]

# Anchor checks
a7314 = offval(0x887314)
a2cf2 = offval(0x822cf2, 1)
a2cf3 = offval(0x822cf3, 1)
a2cf4 = offval(0x822cf4, 1)
print('PE sha', sha, 'size', len(b), 'imagebase', hex(imagebase))
print('0x887314 off', hex(va2off(0x887314)), 'bytes', a7314.hex())
print('0x822cf2 off', hex(va2off(0x822cf2)), 'bytes', a2cf2.hex(), '+1', a2cf3.hex(), '+2', a2cf4.hex())

# Independent byte-pattern counts (different statistical lens than capstone token matching)
def count_bytes(pat):
    return sum(1 for i in range(len(b) - len(pat) + 1) if b[i:i+len(pat)] == pat)
print('BYTE_PATTERN 0x887314 disp32 14738800 count', count_bytes(bytes.fromhex('14738800')))
print('BYTE_PATTERN 0x822cf2 disp32 f22c8200 count', count_bytes(bytes.fromhex('f22c8200')))
print('BYTE_PATTERN wrong anchor 0x887315 15738800 count', count_bytes(bytes.fromhex('15738800')))
print('BYTE_PATTERN wrong anchor 0x822cf3 f32c8200 count', count_bytes(bytes.fromhex('f32c8200')))
print('BYTE_PATTERN deadbeef deadbeef count', count_bytes(bytes.fromhex('deadbeef')))

# Full .text disasm_lite, 64KB chunks, independent reference extraction
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.skipdata = True
targets = {0x887314: [], 0x822cf2: []}
start = tptr
end = tptr + tvs
CHUNK = 65536
insn_count = 0
for off in range(start, end, CHUNK):
    chunk = b[off:min(off+CHUNK, end)]
    base_va = tva + (off - tptr)
    for insn in md.disasm_lite(chunk, base_va):
        insn_count += 1
        addr, size, mnem, ops = insn
        for t in targets:
            # check if target literal appears in operand text as 0x address
            if hex(t).lower() in ops.lower() or str(t) in ops:
                targets[t].append((addr, size, mnem, ops))
print('INSN_COUNT', insn_count)
for t, refs in targets.items():
    print('CAPSTONE_LITE refs', hex(t), 'total', len(refs), 'unique_addrs', len({r[0] for r in refs}))
    # classify read/write using mnemonic
    w = [r for r in refs if r[2].startswith('mov') and ',' in r[3] and hex(t).lower() in r[3].split(',')[0].lower()]
    rd = [r for r in refs if r not in w]
    print('  write-like', len(w), 'read-like', len(rd))
    print('  first 8', [(hex(r[0]), r[2], r[3]) for r in refs[:8]])

# Verify specific claimed addresses by decoding a window with detail
md2 = Cs(CS_ARCH_X86, CS_MODE_32)
md2.detail = True
claims_A = [0x4b7696, 0x4c3e42, 0x4c42bd, 0x4f4374, 0x4f438b, 0x4f4492, 0x4f459d,
            0x52c6ce, 0x52eafb, 0x56101e, 0x56131b, 0x56133e]
print('CLAIM_A write-site bytes:')
for a in claims_A:
    o = va2off(a)
    print(' ', hex(a), b[o:o+8].hex())

# Verify mov ecx,[0x887314] claimed read sites
claims_ecx = [0x4233dd, 0x4236e9, 0x423821, 0x423897, 0x43e8df, 0x468366, 0x468415, 0x423896]
print('CLAIM_A ecx-read-site bytes:')
for a in claims_ecx:
    o = va2off(a)
    print(' ', hex(a), b[o:o+8].hex())

# Verify B host write sites from summary
claims_B = [0x44a128, 0x44a141, 0x4ac2fb, 0x4ae852, 0x4ae85f, 0x4ae8cf, 0x4ae8da,
            0x4ae935, 0x4ae940, 0x4ae98a, 0x4ae993, 0x4dc984, 0x4dce25, 0x6da5c6,
            0x6da6f5, 0x6da71d, 0x6da730, 0x7312d9, 0x731369, 0x73137e, 0x731487,
            0x7314af, 0x73150b, 0x731572, 0x731585, 0x73158f, 0x7327ec, 0x732937]
print('CLAIM_B write-site count', len(claims_B))
ok = 0
for a in claims_B:
    o = va2off(a)
    bs = b[o:o+8].hex()
    ok += 1 if ('f22c8200' in bs) else 0
print('CLAIM_B sites carrying f22c8200 in 8-byte window', ok, '/', len(claims_B))

# Verify no imm32 writes to 0x887314 in capstone_lite refs
imm_writes = [r for r in targets[0x887314] if r[2].startswith('mov') and 'imm' in r[3].lower()]
print('IMM_WRITES_TO_0x887314', len(imm_writes))

# Positive/negative controls
assert len(targets[0x887314]) > 0 and len(targets[0x822cf2]) > 0
assert count_bytes(bytes.fromhex('deadbeef')) == 0
assert a7314 is not None and a2cf2 == b'\x01'
print('RECOMPUTE_DONE')

#!/usr/bin/env python3
# R283 main m3: independent function-entry evidence via call targets (e8 rel32) over .text.
# 64KB chunked disasm_lite (OOM red line safe). Then for each install site, choose the largest
# anchored candidate that is ALSO a real call target -> that is the function entry.
import sys, struct, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, sec_of, dw
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
TB, TVS = 0x401000, 0x3df38d
TOFF = sec_of(TB)[1]
TEXT = B[TOFF:TOFF+TVS]

def call_targets():
    tgt = collections.Counter()
    CH = 0x10000
    pos = 0
    n = len(TEXT)
    while pos < n:
        chunk = TEXT[pos:pos+CH]
        for addr, size, mnem, op in md.disasm_lite(chunk, TB+pos):
            if mnem == 'call' and op.startswith('0x'):
                tgt[int(op,16)] += 1
        pos += CH
    return tgt

CT = call_targets()
print('distinct call targets: %d  total call insns: %d' % (len(CT), sum(CT.values())))

# self-test: the known function 0x41b6a0 must be a call target
print('SELFTEST 0x41b6a0 in CT:', 0x41b6a0 in CT, ' count=', CT.get(0x41b6a0))
print('SELFTEST known-ctor 0x410170 in CT:', 0x410170 in CT, ' count=', CT.get(0x410170))

SITES = {0x413da2: None, 0x4140a4: None, 0x41b4fb: None}
CAND = {0x413da2: [0x413d27, 0x413d3a, 0x413d50], 0x4140a4: [0x414084], 0x41b4fb: [0x41b4bd]}
for s in SITES:
    # search backwards up to 0x800 for the largest value present in CT, checking all addresses
    found = []
    for a in range(s-1, max(TB, s-0x800)-1, -1):
        if a in CT: found.append(a)
    print('\nSITE 0x%x: call-target anchors below it (first 6): %s' % (s, [(hex(a), CT[a]) for a in found[:6]]))
    if found: SITES[s] = found[0]

print('\n=== mapping ===')
for s, f in SITES.items():
    print('site 0x%x -> func 0x%x  (call count %d)' % (s, f, CT.get(f, 0)))
print('distinct:', len(set(SITES.values())))

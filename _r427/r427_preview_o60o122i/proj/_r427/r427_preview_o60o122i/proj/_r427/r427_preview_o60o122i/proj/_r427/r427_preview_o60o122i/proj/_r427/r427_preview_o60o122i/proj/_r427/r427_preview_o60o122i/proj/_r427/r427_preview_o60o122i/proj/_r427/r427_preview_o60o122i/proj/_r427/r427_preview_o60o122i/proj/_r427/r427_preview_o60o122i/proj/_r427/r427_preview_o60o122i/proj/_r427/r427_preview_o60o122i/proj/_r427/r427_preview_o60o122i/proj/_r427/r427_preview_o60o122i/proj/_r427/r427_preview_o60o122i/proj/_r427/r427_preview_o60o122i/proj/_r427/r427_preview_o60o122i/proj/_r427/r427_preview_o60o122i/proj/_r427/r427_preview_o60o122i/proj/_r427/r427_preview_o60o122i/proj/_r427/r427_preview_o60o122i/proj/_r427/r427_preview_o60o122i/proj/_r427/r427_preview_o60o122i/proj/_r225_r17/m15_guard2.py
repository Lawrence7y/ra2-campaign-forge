#!/usr/bin/env python3
"""R225 M15: instruction-accurate guard scan. Only counts a site if the decoded
instruction's op_str actually names the global (avoids byte-level false hits)."""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)
print("sha256", L.SHA, L.SHA == EXP_SHA)

GUARDS = [0xb782a0, 0xb782a4, 0xb782a8, 0xb782ac, 0xb782b0, 0xb782b4]
lo, hi, o0 = L.TLO, L.THI, L.off_of(L.TLO)
blob = L._DATA[o0:o0 + (hi - lo)]

def instr_refs(g):
    """decode-anchored: for each raw occurrence, accept only if some instruction
    starting <= va whose span covers va..va+4 names hex(g) in its op_str."""
    needle = (g & 0xffffffff).to_bytes(4, 'little')
    out, k = [], blob.find(needle)
    while k >= 0:
        va = lo + k
        for back in (0, 1, 2, 3):
            s = va - back
            if s < lo: continue
            i = L._insn(s)
            if i and i.address <= va and va + 4 <= i.address + i.size and ('%#x' % g) in i.op_str:
                out.append((i.address, i.mnemonic + ' ' + i.op_str))
                break
        k = blob.find(needle, k + 1)
    return sorted(set(out))

print("\n=== N1: instruction-accurate guard refs ===")
tot = {}
for g in GUARDS:
    r = instr_refs(g)
    tot[g] = r
    print("  %08x static=%-4s instr_refs=%-3d %s" % (g, hex(L.dword(g)), len(r), [hex(x) for x, _ in r]))
for g, r in tot.items():
    for a, t in r:
        print("     %08x  %s" % (a, t))

print("\n=== N2: guard access polarity (read-before-write = init guard) ===")
for g in (0xb782a4, 0xb782a8, 0xb782ac):
    r = tot[g]
    kinds = []
    for a, t in r:
        kinds.append('W' if re.search(r'^(mov|movzx).*(dword ptr \[0x%x\],)' % g, t) else 'R')
    print("  %08x refs=%d kinds=%s" % (g, len(r), kinds))

print("\n=== N3: mapping table (per category) ===")
TAB = {'LC_ALL': 0x7ce046, 'LC_COLLATE': 0x7d6ce7, 'LC_CTYPE': 0x7d6aa2,
       'LC_MONETARY': 0x7d6830, 'LC_NUMERIC': 0x7d6624, 'LC_TIME': 0x7d60b5}
for n, fn in TAB.items():
    st = L.stats(fn)
    b = L.cfg(fn, cap=4000)
    gs = sorted({m.group(0) for i in b for m in [re.search(r'0xb78[0-9a-f]{3}', i.op_str)] if m})
    print("  %-12s %08x insns=%-4s guards/no=%s" % (n, fn, st['insns'], gs))
ck("N3a LC_ALL and LC_COLLATE are stubs (2 insns, immediate ret)",
   L.stats(0x7ce046)['insns'] == 2 and L.stats(0x7d6ce7)['insns'] == 2,
   (L.stats(0x7ce046)['insns'], L.stats(0x7d6ce7)['insns']))

print("\n=== CONTROLS ===")
ck("P1 sha256", L.SHA == EXP_SHA)
ck("P4 three real guards each have exactly 1 instruction ref",
   all(len(tot[g]) == 1 for g in (0xb782a4, 0xb782a8, 0xb782ac)),
   {hex(g): len(tot[g]) for g in (0xb782a4, 0xb782a8, 0xb782ac)})
ck("N4 0xb782a0 has >= 20 real refs (shared CP global, not a per-category guard)",
   len(tot[0xb782a0]) >= 20, len(tot[0xb782a0]))
print("\nFAILS:", fails if fails else "none")

#!/usr/bin/env python3
"""R225 M16: (a) 0x7d67f9 vs 0x7d6a1d - are they the same helper duplicated?
(b) who writes the three category guards 0xb782a4/a8/ac (whole-image scan)?"""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)
print("sha256", L.SHA, L.SHA == EXP_SHA)

print("\n=== O1: 0x7d6a1d body ===")
a = L.cfg(0x7d6a1d, cap=4000)
print("  stats", {k: L.stats(0x7d6a1d)[k] for k in ('insns', 'bytes', 'rets')})
print("\n=== O2: 0x7d67f9 body ===")
b = L.cfg(0x7d67f9, cap=4000)
print("  stats", {k: L.stats(0x7d67f9)[k] for k in ('insns', 'bytes', 'rets')})
for i in b:
    print("  %08x %-20s %s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))

def norm(insns):
    out = []
    for i in insns:
        t = i.mnemonic + ' ' + i.op_str
        t = re.sub(r'0x[0-9a-f]{6,8}', '0xADDR', t)
        out.append(t)
    return out
n1, n2 = norm(a), norm(b)
print("\n=== O3: normalized(0x7d6a1d) == normalized(0x7d67f9)? ===")
print("  equal:", n1 == n2, " lens:", len(n1), len(n2))
if n1 != n2:
    for k in range(max(len(n1), len(n2))):
        x = n1[k] if k < len(n1) else '<none>'
        y = n2[k] if k < len(n2) else '<none>'
        if x != y:
            print("   diff[%d]: %-40s | %s" % (k, x, y))

print("\n=== O4: whole-image occurrences of the guard globals (any section) ===")
for g in (0xb782a4, 0xb782a8, 0xb782ac, 0xb782b0):
    needle = (g & 0xffffffff).to_bytes(4, 'little')
    hits, k = [], L._DATA.find(needle)
    while k >= 0:
        loc = None
        for nm, v, vs, raw, rsz in L.SECS:
            if raw <= k < raw + rsz:
                loc = (nm, v + (k - raw)); break
        hits.append((hex(k), loc[0] if loc else 'hdr', hex(loc[1]) if loc else '?'))
        k = L._DATA.find(needle, k + 1)
    print("  %08x whole-image hits=%d %s" % (g, len(hits), hits))

print("\n=== O5: immediate-store forms that could write a guard (c705 / a3 style) ===")
for g in (0xb782a4, 0xb782a8, 0xb782ac):
    pat = b'\xc7\x05' + (g & 0xffffffff).to_bytes(4, 'little')
    print("  c705 form for %08x: %d" % (g, L._DATA.count(pat)))
    pat2 = b'\xa3' + (g & 0xffffffff).to_bytes(4, 'little')
    print("  a3 form for %08x: %d" % (g, L._DATA.count(pat2)))

print("\n=== CONTROLS ===")
ck("P1 sha256", L.SHA == EXP_SHA)
ck("P5 both helpers are 27 insns / 55 bytes", 
   (L.stats(0x7d6a1d)['insns'], L.stats(0x7d6a1d)['bytes']) == (L.stats(0x7d67f9)['insns'], L.stats(0x7d67f9)['bytes']) == (27, 55),
   (L.stats(0x7d6a1d)['insns'], L.stats(0x7d67f9)['insns']))
print("\nFAILS:", fails if fails else "none")

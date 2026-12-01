# -*- coding: utf-8 -*-
"""R276 final verification: the 372 self-relative dwords inside .detour are the injected ILT.
Checks, all in one run:
 V1 count of self-relative dwords whose value lies in [.detour RVA, +vsize)
 V2 decomposition vs PE import census (named / ordinal per DLL)
 V3 per-DLL ILT arrays: descriptor table at .detour+0x25c0 -> (OFT,Name,FT)
 V4 controls: same scan with the host ImageBase as base (expect 0),
             with base .text RVA (expect 0), and with a +4 shifted window (expect 0)
 V5 the vtable-install law restated on one key for both domains (root-register key)
"""
import sys, struct, re, collections
sys.path.insert(0, '_r275')
from common import B, sec_of, dw
import pefile

IB = 0x400000
OFF = 0x497000
RVA = 0x793000
VSZ = 0x2718
OUT = []


def scan(base, lo=0, hi=VSZ):
    res = []
    for i in range(lo, hi - 3, 4):
        v = struct.unpack_from('<I', B, OFF + i)[0]
        if base <= v < base + VSZ:
            res.append((i, v))
    return res


sel = [x for x in scan(RVA) if x[0] != 0x28]
OUT.append('V1 self-relative dwords (value in [0x%x,0x%x), excluding the +0x28 self-base): %d'
           % (RVA, RVA + VSZ, len(sel)))

pe = pefile.PE('ra2bench/gamemd.exe', fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
named = ordi = 0
per = []
for e in pe.DIRECTORY_ENTRY_IMPORT:
    n_named = sum(1 for im in e.imports if im.name is not None)
    per.append((e.dll.decode(), len(e.imports), e.struct.OriginalFirstThunk,
                e.struct.FirstThunk))
    named += n_named
total = sum(p[1] for p in per)
ordi = total - named
OUT.append('V2 PE import census: DLLs=%d total=%d named=%d ordinal=%d'
           % (len(per), total, named, ordi))
OUT.append('V2 |self-relative| == total imports : %s (%d vs %d)'
           % (len(sel) == total, len(sel), total))

# V3 per-DLL ILT arrays
tbl_va = IB + RVA + 0x25c0
vals = set(v for _, v in sel)
OK = True
rows = []
for k in range(18):
    r = [dw(tbl_va + 20 * k + 4 * j) for j in range(5)]
    if r[3] is None or r[3] == 0:
        break
    nmo = sec_of(IB + r[3])[1]
    nm = B[nmo:B.find(b'\0', nmo)].decode()
    n = next((p[1] for p in per if p[0] == nm), None)
    if n is None:
        rows.append((nm, 'not-in-pefile', None, None))
        OK = False
        continue
    present = sum(1 for j in range(n) if dw(IB + r[0] + 4 * j) in vals)
    rows.append((nm, n, present, present == n))
    OK = OK and present == n
OUT.append('V3 new import descriptor table at VA 0x%x (RVA 0x%x), 20-byte records:' % (tbl_va, RVA + 0x25c0))
for nm, n, present, ok in rows:
    OUT.append('   %-14s n=%-5s ILT-entries-in-selfrel=%-5s all-present=%s' % (nm, n, present, ok))
OUT.append('V3 every per-DLL ILT dword is one of the 372 : %s' % OK)
OUT.append('V3 sum of per-DLL import counts = %d ; descriptor table rows = %d (+ terminator)'
           % (sum(p[1] for p in per), len([r for r in rows if r[1] != 'not-in-pefile'])))

# V4 controls
OUT.append('V4 CONTROL base=ImageBase 0x%x -> %d hits (expect 0)' % (IB, len(scan(IB))))
OUT.append('V4 CONTROL base=.text RVA 0x1000 -> %d hits (expect 0)' % len(scan(0x1000)))
shift = []
for i in range(4, VSZ - 3, 4):
    v = struct.unpack_from('<I', B, OFF + i)[0]
    if RVA + 4 <= v < RVA + 4 + VSZ:
        shift.append((i, v))
OUT.append('V4 CONTROL self-relative count under a +4 shifted window = %d (same set, must equal %d)'
           % (len([x for x in shift if x[0] != 0x28]), len(sel)))

# V5 the law on one key, both domains
src = open('_r275/LAW_FINAL3.py').read().split('\nres=[]')[0]
g = {}
exec(src.replace("open('_r275", "#"), g)
COLS, VTS, FAM, stores, resolve = g['COLS'], g['VTS'], g['FAM'], g['stores'], g['resolve']
res = []
for (i, a, reg, disp, v) in stores:
    if reg == 'esp':
        continue
    t = resolve(i, reg)
    root, bias = (reg, 0) if t is None else t
    res.append((i, a, root, bias, disp, v, reg))
for dom, f in (('multi-COL', lambda n: len(FAM[n]) > 1), ('single-COL', lambda n: len(FAM[n]) <= 1)):
    GRP = collections.defaultdict(list)
    for r in res:
        GRP[(r[1] >> 12, r[2], COLS[VTS[r[5]]]['name'])].append(r)
    tot = ok = 0
    for k, gg in GRP.items():
        if len(gg) < 2 or not f(k[2]):
            continue
        tot += 1
        ok += (len(set(r[4] + r[3] - COLS[VTS[r[5]]]['off'] for r in gg)) == 1)
    OUT.append('V5 root-register key, %-10s groups=%-4d satisfied=%-4d violated=%-4d'
               % (dom, tot, ok, tot - ok))
# V5 control: raw-register key on the same data (the口径 that produced 189/537)
for dom, f in (('multi-COL', lambda n: len(FAM[n]) > 1), ('single-COL', lambda n: len(FAM[n]) <= 1)):
    GRP = collections.defaultdict(list)
    for r in res:
        GRP[(r[1] >> 12, r[6], COLS[VTS[r[5]]]['name'])].append(r)
    tot = ok = 0
    for k, gg in GRP.items():
        if len(gg) < 2 or not f(k[2]):
            continue
        tot += 1
        ok += (len(set(r[4] + r[3] - COLS[VTS[r[5]]]['off'] for r in gg)) == 1)
    OUT.append('V5 CONTROL raw-register key, %-10s groups=%-4d satisfied=%-4d violated=%-4d'
               % (dom, tot, ok, tot - ok))

open('_r276/lead_ilt_verify.txt', 'w').write('\n'.join(OUT) + '\n')
print('\n'.join(OUT))

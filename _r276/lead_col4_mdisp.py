# -*- coding: utf-8 -*-
"""R276 lead final fact set: COL+4 == MSVC RTTI subobject offset (mdisp), and the
12-class divergence between symbols.json and the primary-view census."""
import sys, struct, json, re, collections
sys.path.insert(0, '_r275')
from common import B, sec_of, dw, raw_span, TIVFT

name_re = re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')


def tdn(td):
    n, o = sec_of(td)
    if o is None or o + 0xd0 > len(B):
        return None
    if struct.unpack_from('<I', B, o)[0] != TIVFT:
        return None
    if not name_re.match(B[o + 8:o + 8 + 200]):
        return None
    return B[o + 8:B.find(b'\0', o + 8)].decode('ascii')


def core(n):
    if n is None:
        return None
    n = n[4:] if n[:4] in ('.?AV', '.?AU') else n
    return n[:-2] if n.endswith('@@') else n


COLS = {}
VTS = {}
for sn in ('.rdata', '.data'):
    base, span = raw_span(sn)
    for c in range(base, base + span - 0x1c, 4):
        if dw(c) != 0:
            continue
        if tdn(dw(c + 0xc)):
            COLS[c] = dw(c + 0xc)
    for va in range(base, base + span - 4, 4):
        v0 = dw(va)
        if v0 is None or sec_of(v0)[0] != '.text':
            continue
        if dw(va - 4) in COLS:
            VTS[va] = dw(va - 4)


def bcds(chd):
    k = dw(chd + 8)
    arr = dw(chd + 0xc)
    if k is None or arr is None:
        return []
    out = []
    for j in range(k):
        b = dw(arr + 4 * j)
        if b is None:
            break
        out.append(b)
    return out


OUT = []
OUT.append('D0 COL=%d vtable=%d names=%d' % (len(COLS), len(VTS),
                                             len({core(tdn(COLS[c])) for c in COLS})))
res = collections.Counter()
own_view = collections.Counter()
diff_by_base = collections.Counter()
for c in sorted(COLS):
    O = dw(c + 4)
    chd = dw(c + 0x10)
    lst = bcds(chd)
    ms = [dw(b + 8) for b in lst]
    if O in ms:
        res['offset-in-own-CHD-mdisp-set'] += 1
        hits = [b for b in lst if dw(b + 8) == O]
        if any(dw(b) == COLS[c] for b in hits):
            own_view['own-td-at-that-mdisp'] += 1
        else:
            diff_by_base[core(tdn(dw(hits[0])))] += 1
    else:
        res['offset-NOT-in-own-CHD'] += 1
OUT.append('D1 COL+4 in its own CHD mdisp set : %s' % (dict(res),))
OUT.append('D2 of those, the BCD at that mdisp carries the COL own td : %s'
           % (dict(own_view),))
OUT.append('D3 the rest are views of a base interface : %s'
           % (diff_by_base.most_common(10),))
bychd = collections.defaultdict(list)
for c in COLS:
    bychd[dw(c + 0x10)].append(c)
sub = notsub = 0
for chd, cs in bychd.items():
    if {dw(c + 4) for c in cs} <= {dw(b + 8) for b in bcds(chd)}:
        sub += 1
    else:
        notsub += 1
OUT.append('D4 CHDs whose COL-offset set is a subset of its own mdisp set : %d / %d'
           % (sub, sub + notsub))
zero = sum(1 for c in COLS if dw(c + 4) == 0)
OUT.append('D5 COL+4 == 0 (primary views) : %d ; != 0 (secondary views) : %d'
           % (zero, len(COLS) - zero))
anom = [(hex(c), core(tdn(COLS[c])), dw(c + 4), dw(dw(c + 0x10) + 8)) for c in sorted(COLS)
        if dw(c + 4) not in [dw(b + 8) for b in bcds(dw(c + 0x10))]]
OUT.append('D6 the 2 COLs whose COL+4 is not in their own CHD (CHD base count / value): %s'
           % (anom,))

# E: symbols.json vs primary-view census
sym = json.load(open('out/reverse/symbols.json'))
recs = [v for v in sym['classes'].values() if isinstance(v, dict) and v.get('vtable_va')]
S = {int(r['vtable_va'], 16) for r in recs}
prim = {v for v, c in VTS.items() if dw(c + 4) == 0}
sec = {v for v, c in VTS.items() if dw(c + 4) != 0}
byvt = {int(r['vtable_va'], 16): r for r in recs}
OUT.append('E0 symbols records=%d distinct vtable_va=%d ; census primary=%d secondary=%d'
           % (len(recs), len(S), len(prim), len(sec)))
OUT.append('E1 S is a subset of census vtables : %s ; |S - prim|=%d ; |prim - S|=%d'
           % (S <= set(VTS), len(S - prim), len(prim - S)))
OUT.append('E2 the %d symbols entries that sit on a SECONDARY vtable:' % len(S - prim))
for v in sorted(S - prim):
    c = VTS[v]
    OUT.append('   vt=0x%x name=%-24s dword[vt-4]=0x%x off=%d symbols col_va=0x%x (off %d)'
               % (v, core(tdn(dw(c + 0xc))), c, dw(c + 4), int(byvt[v]['col_va'], 16),
                  dw(int(byvt[v]['col_va'], 16) + 4)))
OUT.append('E3 the %d primary vtables missing from symbols:' % len(prim - S))
for v in sorted(prim - S):
    OUT.append('   vt=0x%x name=%s vfunc0=0x%x'
               % (v, core(tdn(dw(VTS[v] + 0xc))), dw(v)))
OUT.append('E4 class-name sets: |names(S)-names(prim)|=%d ; all 12 names absent from symbols = %s'
           % (len({core(tdn(dw(VTS[v] + 0xc))) for v in (prim - S)} -
                  {r['name'] for r in recs}),
              all(core(tdn(dw(VTS[v] + 0xc))) not in {r['name'] for r in recs}
                  for v in (prim - S))))
# ILT decomposition, restated with exact accounting numbers
IB, OFF, RVA, VSZ = 0x400000, 0x497000, 0x793000, 0x2718
srel = set(struct.unpack_from('<I', B, OFF + i)[0] for i in range(0, VSZ - 3, 4)
           if RVA <= struct.unpack_from('<I', B, OFF + i)[0] < RVA + VSZ and i != 0x28)
import pefile
pe = pefile.PE('ra2bench/gamemd.exe', fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
tbl = IB + RVA + 0x25c0
n_rva = n_ord = n_desc = 0
for k in range(18):
    r = [dw(tbl + 20 * k + 4 * j) for j in range(5)]
    if not r[3]:
        break
    nm = B[sec_of(IB + r[3])[1]:].split(b'\0')[0].decode()
    n = next(len(e.imports) for e in pe.DIRECTORY_ENTRY_IMPORT if e.dll.decode() == nm)
    for j in range(n):
        v = dw(IB + r[0] + 4 * j)
        if v >> 31:
            n_ord += 1
        else:
            n_rva += 1
    for j in (0, 3, 4):
        if r[j] in srel:
            n_desc += 1
OUT.append('F0 self-relative dwords in .detour (excluding the +0x28 self base) = %d' % len(srel))
OUT.append('F1 ILT slots in the injected descriptor table: total=%d RVA-valued=%d ordinal=%d'
           % (n_rva + n_ord, n_rva, n_ord))
OUT.append('F2 injected descriptor-table dwords that are self-relative (OFT/Name/FT) = %d' % n_desc)
OUT.append('F3 RVA-valued ILT slots all in the self-relative set : %d / %d ; '
           'decomposition %d + %d = %d vs %d'
           % (sum(1 for k in range(18)), n_rva, n_desc, n_rva, n_desc + n_rva, len(srel)))
open('_r276/lead_col4_mdisp.txt', 'w').write('\n'.join(OUT) + '\n')
print('\n'.join(OUT))

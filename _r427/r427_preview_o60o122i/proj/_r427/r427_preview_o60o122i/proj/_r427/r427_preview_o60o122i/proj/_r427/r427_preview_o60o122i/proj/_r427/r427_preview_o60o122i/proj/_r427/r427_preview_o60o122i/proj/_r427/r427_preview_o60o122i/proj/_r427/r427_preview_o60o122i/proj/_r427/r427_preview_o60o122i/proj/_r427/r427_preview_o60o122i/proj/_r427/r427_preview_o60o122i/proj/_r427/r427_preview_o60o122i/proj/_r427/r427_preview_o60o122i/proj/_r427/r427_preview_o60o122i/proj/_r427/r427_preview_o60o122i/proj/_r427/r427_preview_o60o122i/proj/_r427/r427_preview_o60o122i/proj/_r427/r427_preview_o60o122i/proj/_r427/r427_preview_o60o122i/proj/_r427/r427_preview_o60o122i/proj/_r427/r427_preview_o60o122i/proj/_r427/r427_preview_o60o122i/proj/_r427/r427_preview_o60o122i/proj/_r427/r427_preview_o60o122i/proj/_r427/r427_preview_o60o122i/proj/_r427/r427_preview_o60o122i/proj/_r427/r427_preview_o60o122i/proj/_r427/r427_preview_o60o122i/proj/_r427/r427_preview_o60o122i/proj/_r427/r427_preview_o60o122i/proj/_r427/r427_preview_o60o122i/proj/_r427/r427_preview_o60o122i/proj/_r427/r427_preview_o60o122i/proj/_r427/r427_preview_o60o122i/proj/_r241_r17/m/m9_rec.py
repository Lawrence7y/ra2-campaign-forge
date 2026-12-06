"""R241 m9: which dwords do BCA slot values actually point at, and is slot_ok too strict?

m1/m5 disagree: 1002 BCA-referenced record addresses exist, but only 340 satisfy the R240
"valid BCD" predicate (pTD -> .?A name, ncont<=64, pdisp==0xffffffff, mdisp<=0x40000).
Print the 6 dwords of failing records and re-census with relaxed predicates.

Checks
  R0 field-pattern census of all 1002 records: dword[+0xc] value set, dword[+0x14] attr set
  R1 how many records have pdisp != 0xffffffff and what their pTD name looks like
  R2 relaxed predicate (only: pTD in image and name starts .?A) coverage
  R3 do failing records sit inside a class unit header (i.e. they are not records at all)?
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}
exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']

COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)
P = {}
for td, pv in COLofTD.items():
    v0 = [p for p in pv if rd32(p + 4) == 0][0]
    chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    P[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), primary=v0,
                 vals=[rd32(bca + 4 * i) for i in range(num)], name=COLS[v0]['name'])
allb = sorted(set(v for d in P.values() for v in d['vals'] if v))

def slot_ok(v):
    t = rd32(v)
    if not t or sec_of(t) not in ('.rdata', '.data'):
        return False
    nm = cstr_at(t + 8)
    if not nm or not nm.startswith(b'.?A'):
        return False
    nc = rd32(v + 4); m = rd32(v + 8); pd = rd32(v + 0xc)
    return nc is not None and nc <= 64 and pd == 0xffffffff and m is not None and m <= 0x40000

ok = [v for v in allb if slot_ok(v)]
bad = [v for v in allb if not slot_ok(v)]
print('total=%d ok=%d bad=%d' % (len(allb), len(ok), len(bad)))
print('\nfailing records, full 6 dwords:')
for v in bad[:12]:
    d = [rd32(v + 4 * i) for i in range(6)]
    nm = cstr_at(d[0] + 8) if d[0] and sec_of(d[0]) else None
    print('  %08x  %s  pTDname=%s' % (v, ' '.join('%08x' % (x or 0) for x in d),
                                      nm.decode('latin1')[:44] if nm else None))

# field census
c10 = collections.Counter(rd32(v + 0xc) for v in allb)
c14 = collections.Counter(rd32(v + 0x14) for v in allb)
c4 = collections.Counter(rd32(v + 4) for v in allb)
print('\nR0 dword[+0xc] census:', {hex(k) if k and k > 0xfff else k: n for k, n in c10.most_common(8)})
print('R0 dword[+4] (numContainedBases) census:', dict(c4.most_common(8)))
print('R0 dword[+0x14] (attributes) census:', {k: n for k, n in c14.most_common(8)})

# relaxed: pTD valid name
rel = 0
for v in allb:
    t = rd32(v); nm = cstr_at(t + 8) if t and sec_of(t) in ('.rdata', '.data') else None
    if nm and nm.startswith(b'.?A'):
        rel += 1
print('R2 relaxed (pTD name only) coverage: %d / %d' % (rel, len(allb)))

# R3: are failing addresses inside a unit header (bca..col+0x18)?
hdrs = []
for td, d in P.items():
    hdrs.append((d['bca'], d['primary'] + 0x18, td))
hdrs.sort()
import bisect
starts = [h[0] for h in hdrs]
inhead = 0; ex = []
for v in bad:
    i = bisect.bisect_right(starts, v) - 1
    if i >= 0 and hdrs[i][0] <= v < hdrs[i][1]:
        inhead += 1
        if len(ex) < 6:
            ex.append((hex(v), P[hdrs[i][2]]['name'][:30], hex(hdrs[i][0]), hex(hdrs[i][1])))
print('R3 failing records lying inside some class unit header: %d / %d  e.g. %s' % (inhead, len(bad), ex))

# distbuild: the failing ones, where are they?
print('\nfirst 20 failing with sec + 64-byte context owner guess:')
for v in bad[:20]:
    print('  %08x sec=%s  prev=%08x next=%08x' % (v, sec_of(v), rd32(v - 4) or 0, rd32(v + 0x18) or 0))

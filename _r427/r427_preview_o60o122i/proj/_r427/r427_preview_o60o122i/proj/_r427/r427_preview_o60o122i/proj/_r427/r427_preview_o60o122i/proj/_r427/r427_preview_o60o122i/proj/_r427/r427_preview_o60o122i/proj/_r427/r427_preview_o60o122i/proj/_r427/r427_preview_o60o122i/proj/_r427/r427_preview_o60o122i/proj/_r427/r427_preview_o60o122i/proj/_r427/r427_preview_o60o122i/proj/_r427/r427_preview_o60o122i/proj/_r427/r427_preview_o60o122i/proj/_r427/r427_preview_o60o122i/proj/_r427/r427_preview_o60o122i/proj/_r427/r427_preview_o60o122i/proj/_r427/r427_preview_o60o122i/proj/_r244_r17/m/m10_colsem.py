"""R244 m10: complete-object-locator semantics, measured directly.
For every realised vtable (host class X, subobject offset o, vtable VA v) read the COL at v-4
and compare its pTypeDescriptor T and its own offset field o_col against X and o.
This is the missing one-to-one map COL <-> (host, offset).
"""
import sys, collections, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
t0 = time.time()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

rows = []
for c, vs in VTS.items():
    X = COLS[c]['td']
    for v in vs:
        col = rd32(v - 4)
        Xc = COLS[c]['td']; oc = dd(COLS[c]['mdisp'])
        T = rd32(col + 0x0c); oo = dd(rd32(col + 4))
        rows.append(dict(X=X, Xname=COLS[c]['name'], o=oc, v=v, col=col, T=T, Tname=nm(T), oo=oo,
                         same_td=(T == X), same_off=(oo == oc)))
print('R1 realised vtables = %d ; distinct host classes = %d' % (len(rows), len(set(r['X'] for r in rows))))
st = sum(1 for r in rows if r['same_td']); so = sum(1 for r in rows if r['same_off'])
print('R2 COL.pTypeDescriptor == host class: %d / %d' % (st, len(rows)))
print('R3 COL.offset == subobject offset: %d / %d' % (so, len(rows)))
ck('R2 COL.pTD is the host class in every case', st == len(rows), '%d/%d' % (st, len(rows)))
ck('R3 COL.offset equals the subobject offset in every case', so == len(rows), '%d/%d' % (so, len(rows)))

# R4: so with pTD==host and offset==subobject offset, are (host, offset) pairs unique per COL?
pairs = collections.Counter((r['X'], r['o']) for r in rows)
print('R4 distinct (host,offset) = %d ; duplicated = %d' % (len(pairs), sum(1 for v in pairs.values() if v > 1)))
ck('R4 one vtable per (host, offset)', len(pairs) == len(rows), '%d vs %d' % (len(pairs), len(rows)))
ck('R4b COL set is exactly {(host,offset)} realised pairs',
   set((r['T'], r['oo']) for r in rows) == set((r['X'], r['o']) for r in rows))

# R5: the 260 non-zero-offset COLs are then (class, offset) with offset != 0 for that CLASS itself
byX = collections.defaultdict(set)
for r in rows: byX[r['X']].add(r['o'])
multi = [(COLS[[k for k in COLS if COLS[k]['td'] == X][0]]['name'], sorted(byX[X])) for X in byX if len(byX[X]) > 1]
print('R5 classes with more than one vtable (i.e. >1 offset): %d' % len(multi))
for m in sorted(multi, key=lambda x: -len(x[1]))[:15]: print('     %-46s offsets=%s' % m)
ck('R5 number of extra vtables == 1214-954', sum(len(v)-1 for v in byX.values()) == 260,
   '%d' % sum(len(v)-1 for v in byX.values()))

# R6: do the offsets of a class's own extra COLs appear in its OWN BCA?
bad = []
for r in rows:
    if r['o'] == 0: continue
    offs = set(dd(x['mdisp']) for x in P[r['X']]['recs'])
    if r['o'] not in offs: bad.append((r['Xname'], r['o'], sorted(offs)))
print('R6 extra COL offsets that are absent from the class own BCA: %d' % len(bad))
for b in bad[:12]: print('     ', b)
ck('R6 every class owns a COL exactly at each of its own distinct BCA offsets',
   not bad, 'bad=%d' % len(bad))
print('elapsed %.1fs' % (time.time()-t0))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))

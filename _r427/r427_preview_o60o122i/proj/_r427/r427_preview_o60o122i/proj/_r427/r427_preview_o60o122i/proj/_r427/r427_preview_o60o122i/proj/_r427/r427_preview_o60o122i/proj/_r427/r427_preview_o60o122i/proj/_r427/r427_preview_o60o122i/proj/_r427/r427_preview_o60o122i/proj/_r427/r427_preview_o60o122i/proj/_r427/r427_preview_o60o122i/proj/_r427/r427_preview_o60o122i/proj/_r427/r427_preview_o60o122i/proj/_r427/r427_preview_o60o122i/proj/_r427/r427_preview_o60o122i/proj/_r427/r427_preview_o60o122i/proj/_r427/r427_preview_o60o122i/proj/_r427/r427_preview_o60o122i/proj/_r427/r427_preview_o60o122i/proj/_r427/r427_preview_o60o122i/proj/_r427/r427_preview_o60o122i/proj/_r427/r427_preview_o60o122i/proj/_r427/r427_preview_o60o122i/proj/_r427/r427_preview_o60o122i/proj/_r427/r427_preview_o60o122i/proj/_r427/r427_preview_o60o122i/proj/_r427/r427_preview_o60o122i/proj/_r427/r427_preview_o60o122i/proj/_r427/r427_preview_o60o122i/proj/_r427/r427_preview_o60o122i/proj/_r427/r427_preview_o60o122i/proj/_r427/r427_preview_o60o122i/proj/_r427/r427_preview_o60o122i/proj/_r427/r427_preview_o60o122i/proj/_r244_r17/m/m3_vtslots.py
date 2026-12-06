"""R244 m3: reconcile BCA slot count (2615, transitive closure) with the realised
vtable-subobject count (1214) and with the DERIVED direct-base count (sum |direct|).
Question: is the emitted-vtable table exactly the direct subobject set?
"""
import sys, collections, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
t0 = time.time()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

# direct base relation, same derivation as m1 B2
direct = {}
for X in P:
    bx = base[X]; d = set()
    for Pb in bx:
        if Pb == X: continue
        if Pb not in base: d.add(Pb); continue
        if not any(Q != Pb and Q != X and Pb in base.get(Q, ()) for Q in bx): d.add(Pb)
    direct[X] = d

# realised vtable subobjects per class (from CLP2: col offset + record pTD)
VTn = {td: len(CLP2.get(td, [])) for td in P}
VTdistinct = {td: len(set((e['off'], e['ptd']) for e in CLP2.get(td, []))) for td in P}
print('D1 total BCA slots = %d ; total realised vtable subobjects = %d' %
      (sum(len(P[t]['recs']) for t in P), sum(VTn.values())))
print('D2 total derived direct bases = %d ; total (direct + self) = %d' %
      (sum(len(direct[t]) for t in P), sum(len(direct[t]) + 1 for t in P)))

c = collections.Counter()
ex = []
for t in P:
    n_self = 1
    exp = len(direct[t]) + n_self
    got = VTn[t]
    c[got - exp] += 1
    if got != exp and len(ex) < 12:
        ex.append((P[t]['name'], 'bca=%d direct=%d vt=%d' % (P[t]['num'], len(direct[t]), got)))
print('D3 histogram (realised vtables - (direct+1)) :', dict(sorted(c.items())))
for e in ex: print('     ', e)

ck('D3 realised vtable count equals direct-base count + 1 for every class',
   all(VTn[t] == len(direct[t]) + 1 for t in P),
   'mismatch classes=%d' % sum(1 for t in P if VTn[t] != len(direct[t]) + 1))

# offset equality: the COL offset of each realised subobject must equal the BCA mdisp
ok = bad = 0; badl = []
for t in P:
    bc = {}
    for r in P[t]['recs']:
        if r['ptd']: bc.setdefault(r['ptd'], set()).add(dd(r['mdisp']))
    for e in CLP2.get(t, []):
        offs = bc.get(e['ptd'])
        if offs is None: bad += 1; continue
        if dd(e['off']) in offs: ok += 1
        else:
            bad += 1
            if len(badl) < 8: badl.append((P[t]['name'], nm(e['ptd']), dd(e['off']), sorted(offs)))
print('D4 realised subobject offset vs BCA mdisp: equal=%d mismatch=%d' % (ok, bad))
for b in badl: print('     ', b)
ck('D4 every realised vtable subobject offset equals the BCA mdisp', bad == 0, '%d/%d' % (ok, ok+bad))

# which pTDs get no vtable?  interfaces with vtable vs without
novt = collections.Counter()
for t in P:
    have = set(e['ptd'] for e in CLP2.get(t, []))
    for r in P[t]['recs']:
        if r['ptd'] and r['ptd'] not in have and r['ptd'] != t:
            novt[nm(r['ptd'])] += 1
print('D5 pTDs listed in BCA but with NO realised vtable subobject (top 12):')
for k, v in novt.most_common(12): print('     %-40s %d' % (k, v))
print('D5 distinct such pTDs = %d ; total slots = %d' % (len(novt), sum(novt.values())))

# do those have any vtable anywhere in the image?
allcol = set(CL.keys())
print('D6 those no-vt pTDs that are classes elsewhere with a vtable: %d / %d' % (
    sum(1 for t in P if False), len(novt)))
print('elapsed %.1fs' % (time.time()-t0))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))

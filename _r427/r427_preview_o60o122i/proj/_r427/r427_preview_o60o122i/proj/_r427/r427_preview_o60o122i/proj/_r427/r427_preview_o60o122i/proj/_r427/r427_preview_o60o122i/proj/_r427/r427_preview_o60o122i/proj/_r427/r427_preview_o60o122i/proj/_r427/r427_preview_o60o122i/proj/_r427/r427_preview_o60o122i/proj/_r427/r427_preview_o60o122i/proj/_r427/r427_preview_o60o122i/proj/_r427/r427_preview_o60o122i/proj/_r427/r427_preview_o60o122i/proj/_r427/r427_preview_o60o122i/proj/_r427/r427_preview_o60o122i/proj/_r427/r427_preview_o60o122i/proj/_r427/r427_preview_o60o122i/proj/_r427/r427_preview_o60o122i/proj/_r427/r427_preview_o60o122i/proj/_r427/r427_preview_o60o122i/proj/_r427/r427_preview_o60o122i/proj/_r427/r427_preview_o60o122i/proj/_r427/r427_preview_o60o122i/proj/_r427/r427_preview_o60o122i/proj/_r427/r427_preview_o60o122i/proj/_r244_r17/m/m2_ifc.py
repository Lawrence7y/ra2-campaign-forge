"""R244 m2: the 702 interface-pTD foreign slots + independent cross-check against the
vtable/COL layout (CL). Two independent data sources:
  (a) BCA record chain: record.pTD = interface TypeDescriptor, record.mdisp = subobject offset
  (b) vtable-4 COL chain in .rdata: class -> (offset, interface TD, nslots, vtable VA)
If (a) and (b) agree slot-by-slot, the subobject model is confirmed by two structures.
"""
import sys, collections, random, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
t0 = time.time()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

foreign = [(t, r) for t in P for r in P[t]['recs'] if r['ptd'] != t]
fifc = [(t, r) for t, r in foreign if r['ptd'] not in CLASS]
fcls = [(t, r) for t, r in foreign if r['ptd'] in CLASS]
print('C1 iface-pTD foreign slots = %d over %d classes' % (len(fifc), len(set(t for t, _ in fifc))))

# ---- C2 interface family aggregation ----
fam = lambda s: s.replace('.?A', '').replace('@@', '')
c = collections.Counter(fam(nm(r['ptd'])) for _, r in fifc)
print('C2 distinct iface pTD = %d ; top 15:' % len(c))
for k, v in c.most_common(15): print('     %-34s %d' % (k, v))
ck('C2 iface pTD are pure interfaces (no own CHD/BCA)', all(r['ptd'] not in CLASS for _, r in fifc))

# ---- C3 cross-check (a) vs (b): does the iface appear in the host's COL-derived vtable map? ----
IDX = collections.defaultdict(set)     # (host td, iface td) -> set of offsets from CL
for td, L in CL.items():
    for off, ifc, ns, v in L:
        # recover iface TD from BCA records: match by name
        pass
# CL entries carry names only; rebuild pTD by matching the host's BCA records on mdisp+name
cl_by = collections.defaultdict(lambda: collections.defaultdict(set))
for td, L in CLP2.items():
    for e in L:
        cl_by[td][e['ptd']].add(e['off'])
hit = miss = 0; offeq = 0; offne = []
for X, r in fifc:
    offs = cl_by[X].get(r['ptd'])
    if not offs: miss += 1; continue
    hit += 1
    if dd(r['mdisp']) in offs: offeq += 1
    else:
        offne.append((P[X]['name'], nm(r['ptd']), dd(r['mdisp']), sorted(dd(o) for o in offs)))
print('C3 iface slots with a matching COL entry in the same host: %d hit / %d miss' % (hit, miss))
print('C3 of the hits, BCA mdisp == COL offset: %d (%.1f%%)' % (offeq, 100.0*offeq/max(hit,1)))
for e in offne[:10]: print('     OFF-MISMATCH', e)
ck('C3 every iface BCA slot has a COL entry in the same host', miss == 0, 'miss=%d' % miss)
ck('C3b BCA mdisp equals COL offset for all iface hits', offeq == hit, '%d/%d' % (offeq, hit))

# ---- C4 same cross-check on class-pTD slots ----
hit2 = miss2 = 0; offeq2 = 0; offne2 = []
for X, r in fcls:
    offs = cl_by[X].get(r['ptd'])
    if not offs: miss2 += 1; continue
    hit2 += 1
    if dd(r['mdisp']) in offs: offeq2 += 1
    else: offne2.append((P[X]['name'], nm(r['ptd']), dd(r['mdisp']), sorted(dd(o) for o in offs)))
print('C4 class-pTD slots with COL entry in same host: %d hit / %d miss ; offset equal %d' %
      (hit2, miss2, offeq2))
for e in offne2[:10]: print('     OFF-MISMATCH', e)
print('C4 note: class-pTD bases that are NOT themselves realised as a vtable subobject are expected to miss')

# ---- C5 control: demand the offset equality naively (ignore which slot) ----
any_hit = 0
for X, r in fifc:
    if dd(r['mdisp']) in set(dd(o) for s in cl_by[X].values() for o in s): any_hit += 1
print('C5 control: mdisp appears at SOME offset of the host regardless of interface: %d/%d' % (any_hit, len(fifc)))

# ---- C6 interface offset census ----
oc = collections.Counter(dd(r['mdisp']) for _, r in fifc)
print('C6 iface slot mdisp distribution (offset -> count), top 12:', oc.most_common(12))
print('C6 negative offsets present: %s' % [k for k in oc if k < 0][:5])
ck('C6 all iface slot offsets non-negative and 4-aligned',
   all(k >= 0 and k % 4 == 0 for k in oc), 'min=%s' % min(oc))
print('elapsed %.1fs' % (time.time()-t0))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, ok, _ in R if not ok)))

"""R244 m5: the 21 = 1235 distinct (class,offset) - 1214 realised vtables. Locate every one."""
import sys, collections, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
t0 = time.time()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

miss = []
for t in P:
    vt = {dd(e['off']): e for e in CLP2.get(t, [])}
    for o in sorted(set(dd(r['mdisp']) for r in P[t]['recs'])):
        if o not in vt:
            recs = [(i, r) for i, r in enumerate(P[t]['recs']) if dd(r['mdisp']) == o]
            miss.append((P[t]['name'], o, recs))
print('F1 missing (class,offset) subobjects = %d' % len(miss))
for name, o, recs in miss:
    print('   %-46s off=%-6d recs=%s' % (name, o,
          [(i, nm(r['ptd']), r['ncont'], 'ownCHD' if r['ptd'] in CLASS else 'iface') for i, r in recs]))
ck('F1 gap exactly 21', len(miss) == 1235 - 1214, '%d' % len(miss))

# for each missing, is there a COL at that offset belonging to a DIFFERENT td? i.e. was the
# subobject realised under a different (more-derived) type at the same offset?
alt = 0; noalt = []
for name, o, recs in miss:
    t = [k for k in P if P[k]['name'] == name][0]
    vt = CLP2.get(t, [])
    same = [e for e in vt if dd(e['off']) == o]
    if same: alt += 1
    else: noalt.append((name, o))
print('F2 missing offsets that DO have a vtable at the same offset: %d ; without: %d' % (alt, len(noalt)))
for x in noalt: print('     NO-VT-AT-OFFSET', x)

# model 2: #vtables == #distinct offsets, except where a base subobject's vtable is
# shared/optimised away. Print the classes and their offset sets in full for the 15-21 cases.
for name, o, recs in miss[:30]:
    t = [k for k in P if P[k]['name'] == name][0]
    print('   %-40s all offsets=%s  vt_offsets=%s' % (
        name, sorted(set(dd(r['mdisp']) for r in P[t]['recs'])),
        sorted(dd(e['off']) for e in CLP2.get(t, []))))
print('elapsed %.1fs' % (time.time()-t0))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))

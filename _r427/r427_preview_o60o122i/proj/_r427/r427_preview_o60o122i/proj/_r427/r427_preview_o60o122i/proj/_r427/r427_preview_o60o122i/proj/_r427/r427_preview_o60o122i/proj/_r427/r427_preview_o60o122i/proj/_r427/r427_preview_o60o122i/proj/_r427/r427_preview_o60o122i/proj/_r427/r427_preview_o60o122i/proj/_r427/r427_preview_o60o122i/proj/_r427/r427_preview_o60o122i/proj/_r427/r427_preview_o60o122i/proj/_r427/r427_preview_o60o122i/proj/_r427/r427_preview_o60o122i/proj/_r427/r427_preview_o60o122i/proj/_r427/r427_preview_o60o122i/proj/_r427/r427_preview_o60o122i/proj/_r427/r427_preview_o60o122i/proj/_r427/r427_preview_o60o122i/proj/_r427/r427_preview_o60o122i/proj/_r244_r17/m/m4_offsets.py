"""R244 m4: explain the 1214 realised-vtable count. Hypothesis: VC6 emits ONE vfptr per
distinct subobject OFFSET, so #vtables(class) == #distinct mdisp in its BCA, and every
realised vtable's (offset,pTD) pair is one of those slots. Test all four directions.
"""
import sys, collections, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
t0 = time.time()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

tot_off = 0; tot_vt = 0; mism = []; dup = []
for t in P:
    offs = set(dd(r['mdisp']) for r in P[t]['recs'])
    vt = [e for e in CLP2.get(t, [])]
    tot_off += len(offs); tot_vt += len(vt)
    if len(vt) != len(offs):
        mism.append((P[t]['name'], P[t]['num'], len(offs), len(vt)))
    # duplicated offsets among realised vtables?
    vo = [dd(e['off']) for e in vt]
    if len(set(vo)) != len(vo): dup.append((P[t]['name'], sorted(vo)))
print('E1 distinct (class,offset) subobjects = %d ; realised vtables = %d' % (tot_off, tot_vt))
print('E2 classes where #vtables != #distinct offsets: %d' % len(mism))
for m in mism[:12]: print('     ', m)
print('E3 classes with two realised vtables at the SAME offset: %d %s' % (len(dup), dup[:5]))
ck('E2 #vtables == #distinct BCA offsets per class', len(mism) == 0, 'mismatch=%d' % len(mism))
ck('E3 no two realised vtables share an offset in one class', len(dup) == 0, 'dup=%d' % len(dup))

# every class must have an offset-0 vtable whose pTD is itself
no0 = []; wrong0 = []
for t in P:
    vt = CLP2.get(t, [])
    z = [e for e in vt if dd(e['off']) == 0]
    if not z: no0.append(P[t]['name'])
    elif len(z) != 1: wrong0.append((P[t]['name'], len(z)))
    else:
        if z[0]['ptd'] != t and z[0]['ptd'] != P[t]['td']: wrong0.append((P[t]['name'], 'ptd=' + nm(z[0]['ptd'])))
print('E4 classes with no offset-0 vtable: %d %s' % (len(no0), no0[:5]))
print('E4 classes whose offset-0 vtable pTD is not the class itself: %d %s' % (len(wrong0), wrong0[:5]))
ck('E4 every class has exactly one offset-0 vtable keyed to itself',
   len(no0) == 0 and len(wrong0) == 0, 'no0=%d wrong0=%d' % (len(no0), len(wrong0)))

# E5: slots whose offset has a vtable but with a different pTD at that offset
conf = []
for t in P:
    vt_off = {dd(e['off']): e['ptd'] for e in CLP2.get(t, [])}
    for r in P[t]['recs']:
        o = dd(r['mdisp'])
        if o in vt_off and r['ptd'] and vt_off[o] != r['ptd']:
            conf.append((P[t]['name'], o, nm(r['ptd']), nm(vt_off[o])))
print('E5 offsets where the realised vtable pTD differs from the BCA record pTD: %d' % len(conf))
for c in conf[:10]: print('     ', c)

# E6: which BCA records lost the vtable contest at a shared offset
lost = collections.Counter()
for t in P:
    vt_off = {dd(e['off']): e['ptd'] for e in CLP2.get(t, [])}
    for r in P[t]['recs']:
        o = dd(r['mdisp'])
        if r['ptd'] and o in vt_off and vt_off[o] != r['ptd']:
            lost[nm(r['ptd'])] += 1
print('E6 pTDs that lost the shared-offset contest (top 10):', lost.most_common(10))
print('E6 total lost slots = %d ; 2615 - 1214 = %d' % (sum(lost.values()), 2615 - 1214))
ck('E6 lost slots account for 2615 - 1214', sum(lost.values()) == 2615 - 1214,
   '%d vs %d' % (sum(lost.values()), 2615 - 1214))
print('elapsed %.1fs' % (time.time()-t0))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))

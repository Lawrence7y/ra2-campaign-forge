"""R244 m26: characterise the 205 COLs whose 6th dword is a BCD pointer.
  V1 the pointed BCD: mdisp, ncont, pTD name, and whether that pTD is a base of the COL class
  V2 is the pointed pTD's own primary vtable the SAME vtable (i.e. the vtable is shared)?
  V3 are the 205 exactly the classes whose primary vtable code is a base's?
  V4 control: for the 1009 zeros, is the class's primary vtable referenced by code?
  V5 pitch: 0x18 = 0x14 + 4 padding? test by checking dword p+0x14 zero-rate and by
     whether any structure begins at p+0x14 (already: 0 of 205 are COL/vtable/CHD/BCA/TD)
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

cols = list(COLS.values())
six = [c for c in cols if rd32(c['p'] + 0x14)]
print('V0 nonzero-6th COLs = %d ; all have COL offset 0: %s'
      % (len(six), all(dd(c['mdisp']) == 0 for c in six)))
rows = []
for c in six:
    v = rd32(c['p'] + 0x14)
    T = rd32(v); m = dd(rd32(v + 8)); nc = rd32(v + 4)
    rows.append((c, v, T, m, nc))
print('V1 the pointed records:')
for c, v, T, m, nc in rows[:12]:
    print('   %-46s -> BCD %s  pTD=%-40s mdisp=%d ncont=%d base_of_self=%s'
          % (nm(c['td']), hex(v), nm(T), m, nc, T in base.get(c['td'], ())))
same_vt = 0; diff_vt = 0
for c, v, T, m, nc in rows:
    # does T own a primary COL whose vtable VA is the same as c's vtable VA?
    cv = VTS[c['p']][0]
    tv = [VTS[q][0] for q in COLS if COLS[q]['td'] == T and dd(COLS[q]['mdisp']) == 0 and VTS.get(q)]
    if tv and tv[0] == cv: same_vt += 1
    else: diff_vt += 1
print('V2 pointed type owns the SAME primary vtable: %d ; different: %d' % (same_vt, diff_vt))
inbase = sum(1 for c, v, T, m, nc in rows if T in base.get(c['td'], ()))
print('V3 pointed pTD is a base of the COL class: %d / %d' % (inbase, len(rows)))
iseq = sum(1 for c, v, T, m, nc in rows if T == c['td'])
print('V3b pointed pTD equals the COL class itself: %d' % iseq)
zero = [c for c in cols if not rd32(c['p'] + 0x14)]
print('V4 zero-6th COLs = %d ; of which offset 0: %d' % (len(zero), sum(1 for c in zero if dd(c['mdisp']) == 0)))
attr = collections.Counter(P[c['td']]['attr'] if c['td'] in P else None for c in six)
attrz = collections.Counter(P[c['td']]['attr'] if c['td'] in P else None for c in zero)
print('V5 CHD attributes of the class: nonzero6th %s ; zero6th %s' % (dict(attr), dict(attrz)))
name = collections.Counter(nm(c['td']).replace('.?AV', 'V').replace('.?AU', 'U') for c in six)
print('V5b top classes with nonzero 6th dword:', name.most_common(10))
print('%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))

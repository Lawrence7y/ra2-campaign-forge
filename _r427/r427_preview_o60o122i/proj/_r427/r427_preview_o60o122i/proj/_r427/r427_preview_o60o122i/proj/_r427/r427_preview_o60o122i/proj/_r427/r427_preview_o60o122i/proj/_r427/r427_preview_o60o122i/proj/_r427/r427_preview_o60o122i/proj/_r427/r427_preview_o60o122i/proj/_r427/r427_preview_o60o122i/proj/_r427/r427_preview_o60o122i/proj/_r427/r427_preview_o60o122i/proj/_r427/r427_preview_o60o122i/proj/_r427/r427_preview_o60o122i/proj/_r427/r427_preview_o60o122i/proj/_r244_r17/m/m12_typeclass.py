"""R244 m12: per-TYPE law for the 34 no-CHD (no-COL) types.
For each type T that appears as a BCA record pTD but owns no COL, look at every (host,offset)
position where T appears: is a vfptr realised there?
  T1 per-type census: n_positions / realised / not-realised
  T2 law: each no-CHD type is uniformly realised or uniformly not (no mixed type)
  T3 the not-realised types are exactly 5 and they coincide with the 21 missing positions
  T4 control: the 954 CHD types are always realised at their own offset-0 position
"""
import sys, collections, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
t0 = time.time()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

realised = set()
for X in P:
    for e in CLP2.get(X, []): realised.add((X, dd(e['off'])))

allptd = set()
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: allptd.add(r['ptd'])
nochd = sorted(allptd - set(P))
pos = collections.defaultdict(set)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: pos[r['ptd']].add((X, dd(r['mdisp'])))
rows = []
for T in nochd:
    ps = pos[T]; re = sum(1 for x in ps if x in realised)
    rows.append((nm(T), len(ps), re, len(ps) - re))
print('T1 the %d no-CHD types (name, positions, realised, not):' % len(rows))
for r in sorted(rows, key=lambda x: x[1], reverse=True): print('   %-56s %3d %3d %3d' % r)
mixed = [r for r in rows if r[2] and r[3]]
print('T2 mixed types = %d %s' % (len(mixed), mixed[:5]))
ck('T2 every no-CHD type is uniformly realised or uniformly not', not mixed, 'mixed=%d' % len(mixed))
dead = [r for r in rows if r[2] == 0]
print('T3 types never realised: %d -> %s' % (len(dead), [d[0] for d in dead]))
deadpos = set()
for T in nochd:
    if all(x not in realised for x in pos[T]): deadpos |= pos[T]
print('T3b positions of never-realised types = %d ; equals the 21 missing: %s'
      % (len(deadpos), len(deadpos) == 21))
ck('T3 never-realised types account for all 21 missing positions', len(deadpos) == 21, '%d' % len(deadpos))

# T4 control on CHD types
bad = []
for T in P:
    if (T, 0) not in realised: bad.append(P[T]['name'])
print('T4 CHD classes without a realised offset-0 vfptr: %d %s' % (len(bad), bad[:5]))
ck('T4 every CHD class is realised at offset 0', not bad, '%d' % len(bad))

# T5 which types are the "always realised" ones
alive = [r for r in rows if r[3] == 0]
print('T5 always-realised no-CHD types: %d' % len(alive))
for r in sorted(alive, key=lambda x: -x[1]): print('   %-56s %3d' % (r[0], r[1]))
print('T5b sum of positions over always-realised = %d ; over never-realised = %d'
      % (sum(r[1] for r in alive), sum(r[1] for r in dead)))
print('T6 total distinct (host,offset) positions = %d ; realised = %d ; not = %d'
      % (sum(len(set((X, dd(r["mdisp"])) for X in P for r in P[X]['recs'] if r['ptd'])) for _ in [0]),
         len(realised),
         sum(len(set((X, dd(r["mdisp"])) for X in P for r in P[X]['recs'] if r['ptd'])) for _ in [0]) - len(realised)))
print('elapsed %.1fs' % (time.time()-t0))
print('\n%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))

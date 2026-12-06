"""R241 m6: OWNERSHIP of each of the 1002 BCD records, and the true group layout.

m5 killed the "records follow their own COL" model (holds 25/954 wholly) and the
"records precede own BCA" model (261/954).  The dump shows the two shapes interleave:
   CDFile  group: [BCA][pad][CHD][COL][its 4 records 0x7fa4f0..0x7fa538]
   CCFile  group: [its 1 new record 0x7fa550][BCA][pad][CHD][COL]
So the question is not "before or after" but "who emitted this record".

Law tested here:
  OWN(r) = the class among all classes referencing r whose primary COL address is smallest.
  That class is the emitter of r; a later (higher-address) class merely reuses it.
Checks
  O1 every one of the 1002 records has OWN defined (>=1 referrer)
  O2 for every class, its emitted records sit in one contiguous 0x18 run touching
     either its own unit (after COL) or its own unit (before BCA)
  O3 emitted runs of two different classes never overlap
  O4 emission order by primary COL is monotone: max(addr of K's run) < min(addr of K+1's
     run) whenever both emit  -- i.e. the arena is append-only in primary order
Controls
  X1 order by name  -> monotonicity must break
  X2 order by bca address -> reported (equal to primary order? measured)
  X3 owner defined by SMALLEST bca instead of smallest primary -> compare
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

R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

allb = set(v for d in P.values() for v in d['vals'] if v)
refs = collections.defaultdict(list)
for td, d in P.items():
    for v in d['vals']:
        if v:
            refs[v].append(td)
ck('O1 every record has >=1 referrer', set(refs) == allb, 'records=%d referenced=%d' % (len(allb), len(refs)))

own_prim = {}; own_bca = {}
for r, tds in refs.items():
    own_prim[r] = min(tds, key=lambda t: P[t]['primary'])
    own_bca[r] = min(tds, key=lambda t: P[t]['bca'])
diff = sum(1 for r in allb if own_prim[r] != own_bca[r])
print('X3 owners differing when keyed by bca vs by primary: %d / %d' % (diff, len(allb)))

emitted = collections.defaultdict(list)
for r in allb:
    emitted[own_prim[r]].append(r)
cnt = collections.Counter(len(v) for v in emitted.values())
print('O1b classes that emit >=1 record: %d / %d ; per-class emitted histogram: %s'
      % (len(emitted), len(P), dict(sorted(cnt.items()))))

# O2: contiguity + touch
def run_ok(lst):
    s = sorted(lst)
    return all(s[i + 1] - s[i] == 0x18 for i in range(len(s) - 1)), s

touch = collections.Counter(); examples = collections.defaultdict(list)
bad = []
for td, lst in emitted.items():
    d = P[td]
    ok, s = run_ok(lst)
    if not ok:
        bad.append((d['name'][:36], [hex(x) for x in s][:8]))
        continue
    if s[0] == d['primary'] + 0x18:
        touch['after_col'] += 1
    elif s[-1] + 0x18 == d['bca']:
        touch['before_bca'] += 1
    elif s[-1] + 0x18 == d['primary'] + 0x18:
        touch['after_col'] += 1
    else:
        touch['detached'] += 1
        if len(examples['detached']) < 6:
            examples['detached'].append((d['name'][:36], hex(s[0]), hex(s[-1]),
                                         hex(d['primary']), hex(d['bca'])))
print('O2 emitted runs contiguous: %d/%d bad=%s' % (len(emitted) - len(bad), len(emitted), bad[:4]))
print('O2 run position relative to own unit:', dict(touch))
print('   detached samples:', examples['detached'])
ck('O2 emitted runs are contiguous 0x18', not bad, 'bad=%d' % len(bad))

# O3: overlap of emitted runs
span = {}
ov = 0
for td, lst in emitted.items():
    s = sorted(lst)
    span[td] = (s[0], s[-1])
    for other in allb:
        pass
for td, (a, b) in span.items():
    for r in range(a, b + 0x18, 0x18):
        if r in allb and own_prim[r] != td:
            ov += 1
ck('O3 emitted runs never overlap', ov == 0, 'overlaps=%d' % ov)

# O4: monotone arena in primary order
order = sorted([td for td in emitted], key=lambda t: P[t]['primary'])
mono_bad = []
prev_hi = -1
for td in order:
    a, b = span[td]
    if a <= prev_hi:
        mono_bad.append((P[td]['name'][:34], hex(a), hex(prev_hi)))
    prev_hi = max(prev_hi, b)
print('O4 blocks out of ascending order: %d' % len(mono_bad))
ck('O4 arena is append-only in primary order', not mono_bad, 'violations=%d %s' % (len(mono_bad), mono_bad[:4]))

# X1: name order
order_n = sorted([td for td in emitted], key=lambda t: P[t]['name'])
prev_hi = -1; nb = 0
for td in order_n:
    a, b = span[td]
    if a <= prev_hi:
        nb += 1
    prev_hi = max(prev_hi, b)
ck('X1 name order breaks monotonicity (control)', nb > 20, 'violations=%d' % nb)

# --- full sequence of elements in address order, grouped ---
elem = []
for td, d in P.items():
    elem.append((d['bca'], 'BCA', td)); elem.append((d['chd'], 'CHD', td))
for p, c in COLS.items():
    elem.append((p, 'COL', c['td']))
for r in allb:
    elem.append((r, 'BCD', own_prim[r]))
elem.sort()
print('\nO5 element census: BCA=%d CHD=%d COL=%d BCD=%d total=%d'
      % (sum(1 for e in elem if e[1] == 'BCA'), sum(1 for e in elem if e[1] == 'CHD'),
         sum(1 for e in elem if e[1] == 'COL'), sum(1 for e in elem if e[1] == 'BCD'), len(elem)))

# pattern string of the first 60 elements: owner changes show the group order
def pat(kind):
    return {'BCA': 'B', 'CHD': 'H', 'COL': 'C', 'BCD': 'r'}[kind]
seq = ''.join(pat(k) for a, k, t in elem)
print('O5 first 120 symbols:', seq[:120])
# compress into runs
runs = []
for a, k, t in elem:
    if runs and runs[-1][0] == k and a == runs[-1][2] + 4:
        runs[-1][2] = a; runs[-1][3] += 1
    else:
        runs.append([k, a, a, 1])
print('O5 run-length of element kinds (first 40):', [(r[0], r[3]) for r in runs[:40]])

# per-class group: address span of the whole unit (bca..col) vs its records
print('\nO6 first 30 classes: primary, bca, emitted-run, header span')
for td in sorted(P, key=lambda t: P[t]['primary'])[:30]:
    d = P[td]
    e = span.get(td)
    print('  %-46s prim=%08x bca=%08x emit=%s' %
          (d['name'][:46], d['primary'], d['bca'],
           ('%08x..%08x(%d)' % (e[0], e[1], (e[1] - e[0]) // 0x18 + 1)) if e else 'none'))
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))
for t, c, e in R:
    if not c:
        print('  FAILED:', t, e)

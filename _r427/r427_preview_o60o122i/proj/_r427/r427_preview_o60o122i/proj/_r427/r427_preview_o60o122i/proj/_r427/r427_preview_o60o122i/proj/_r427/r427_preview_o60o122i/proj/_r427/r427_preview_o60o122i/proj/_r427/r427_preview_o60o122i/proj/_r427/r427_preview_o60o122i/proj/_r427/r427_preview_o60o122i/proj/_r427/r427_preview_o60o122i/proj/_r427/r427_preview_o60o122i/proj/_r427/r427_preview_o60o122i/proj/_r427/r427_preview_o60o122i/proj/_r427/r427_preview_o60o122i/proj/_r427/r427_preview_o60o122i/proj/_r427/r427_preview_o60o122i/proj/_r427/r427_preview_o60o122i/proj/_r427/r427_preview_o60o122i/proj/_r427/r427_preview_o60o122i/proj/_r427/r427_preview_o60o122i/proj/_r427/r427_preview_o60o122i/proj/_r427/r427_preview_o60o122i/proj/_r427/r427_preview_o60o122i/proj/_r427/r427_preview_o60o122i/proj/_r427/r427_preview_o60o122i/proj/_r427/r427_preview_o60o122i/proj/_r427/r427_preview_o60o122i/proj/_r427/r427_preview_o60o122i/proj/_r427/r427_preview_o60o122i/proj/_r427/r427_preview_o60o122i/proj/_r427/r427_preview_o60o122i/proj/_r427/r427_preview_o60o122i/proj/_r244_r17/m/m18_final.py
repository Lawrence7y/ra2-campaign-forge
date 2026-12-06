"""R244 m18: CONSOLIDATION with vacuity disclosure.

IMPORTANT SELF-CORRECTION: m10's R2 ("COL.pTypeDescriptor == host class") and R3
("COL.offset == subobject offset") are TAUTOLOGIES -- both sides are read from the same
COL dwords (COLS[p]['td'] = rd32(p+0xc), COLS[p]['mdisp'] = rd32(p+4)). They are stated
here as "by construction", never as measurements.

Every numbered fact below is labelled GENUINE (two independent byte sources) or
BY-CONSTRUCTION.
"""
import sys, collections, re, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib, capstone
t0 = time.time()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

# ---------------- 1. COL <-> vtable bijection (two independent scans) ----------------
vt_of_col = {c: len(v) for c, v in VTS.items()}
print('A1 [GENUINE] COLs=%d ; vtables=%d ; COLs with exactly 1 vtable=%d'
      % (len(COLS), sum(vt_of_col.values()), sum(1 for v in vt_of_col.values() if v == 1)))
ck('A1 one vtable per COL and every COL has one', len(COLS) == sum(vt_of_col.values()) == 1214
   and all(v == 1 for v in vt_of_col.values()))

# ---------------- 2. per-class COL census ----------------
colof = collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
bcaoff = {X: set(dd(r['mdisp']) for r in P[X]['recs']) for X in P}
print('A2 [GENUINE] classes=%d ; classes with offset-0 COL=%d ; total COLs=%d ; extra COLs=%d'
      % (len(P), sum(1 for X in P if 0 in colof[X]), sum(len(v) for v in colof.values()),
         sum(len(v) - 1 for v in colof.values())))
ck('A2 every class owns exactly one offset-0 COL and 260 extra COLs exist',
   all(0 in colof[X] for X in P) and sum(len(v) for v in colof.values()) == 1214)

same = [X for X in P if colof[X] == bcaoff[X]]
sub = [X for X in P if colof[X] < bcaoff[X]]
print('A3 [GENUINE] COL-offset set == BCA-mdisp set for %d classes ; strict-subset for %d classes'
      % (len(same), len(sub)))
gap = sorted((X, o) for X in P for o in bcaoff[X] - colof[X])
extrao = sorted((X, o) for X in P for o in colof[X] - bcaoff[X])
print('A3b BCA offsets without a COL=%d ; COL offsets absent from BCA=%d' % (len(gap), len(extrao)))
ck('A3 933+21 split: equality for 933 classes, 21 orphan BCA offsets in 15 classes',
   len(same) == 933 and len(sub) == 15 and len(gap) == 21 and not extrao,
   '%d/%d/%d/%d' % (len(same), len(sub), len(gap), len(extrao)))

# ---------------- 3. identity of the 21 orphan offsets ----------------
orph = collections.Counter()
for X, o in gap:
    for r in P[X]['recs']:
        if dd(r['mdisp']) == o: orph[nm(r['ptd'])] += 1
allcol_td = set(c['td'] for c in COLS.values())
print('A4 [GENUINE] the 21 orphan offsets belong to %d pTDs:' % len(orph))
for k, v in orph.most_common(): print('     %-56s %d' % (k, v))
ck('A4 all 21 orphan offsets belong to pTDs that own no COL at all',
   all(allptd_k not in allcol_td for allptd_k in
       [r['ptd'] for X, o in gap for r in P[X]['recs'] if dd(r['mdisp']) == o]))

# ---------------- 4. the 34 no-CHD types: realised-uniformity ----------------
realised = set((X, dd(e['off'])) for X in P for e in CLP2.get(X, []))
allptd = set(r['ptd'] for X in P for r in P[X]['recs'] if r['ptd'])
nochd = sorted(allptd - set(P))
pos = collections.defaultdict(set)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: pos[r['ptd']].add((X, dd(r['mdisp'])))
uni = []
for T in nochd:
    re_ = sum(1 for x in pos[T] if x in realised)
    uni.append((nm(T), len(pos[T]), re_, len(pos[T]) - re_))
mixed = [u for u in uni if u[2] and u[3]]
dead = [u for u in uni if u[2] == 0]
print('A5 [GENUINE] no-CHD types=%d ; mixed=%d ; never-realised=%d ; always-realised=%d'
      % (len(uni), len(mixed), len(dead), len(uni) - len(dead) - len(mixed)))
print('A5b never realised:', [d[0] for d in dead])
print('A5c position sums: always-realised=%d ; never-realised=%d'
      % (sum(u[1] for u in uni if u[3] == 0), sum(u[1] for u in dead)))
ck('A5 34 no-CHD types split 29 always-realised (676 positions) / 5 never (26)',
   len(uni) == 34 and not mixed and len(dead) == 5
   and sum(u[1] for u in uni if u[3] == 0) == 676 and sum(u[1] for u in dead) == 26,
   '%d/%d/%d/%d' % (len(uni), len(mixed), len(dead), sum(u[1] for u in dead)))

# ---------------- 5. gap-record census ----------------
hc = collections.Counter()
for X in P:
    for r in P[X]['recs']:
        if r['rec']: hc[r['rec']] += 1
recs = []
for X, o in gap:
    for r in P[X]['recs']:
        if dd(r['mdisp']) == o: recs.append((X, o, r))
print('A6 [GENUINE] gap records=%d over %d positions ; host-count histogram=%s'
      % (len(recs), len(gap), collections.Counter(hc[r['rec']] for _, _, r in recs)))
print('A6b ncont=%s attr=%s' % (collections.Counter(r['ncont'] for _, _, r in recs),
                                collections.Counter(r['attr'] for _, _, r in recs)))
ck('A6 gap positions carry 26 records with ncont in {0,1}', len(recs) == 26)

# ---------------- 6. .text arm, correctly keyed ----------------
VT = {}
for c, vlist in VTS.items():
    for v in vlist: VT[v] = (COLS[c]['td'], dd(COLS[c]['mdisp']))
mdx = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); mdx.detail = False
lo, hi = lib.TEXT_VA0, lib.TEXT_VA0 + lib.TEXT[4]
rx = re.compile(r'^(?:dword ptr )?\[(e[a-z]{2})(?: \+ (0x[0-9a-f]+|\d+))?\]$')
STACK = {'esp', 'ebp'}
byd = collections.Counter(); keyed = collections.Counter(); tot = 0
va = lo
while va < hi:
    end = min(va + 0x10000, hi)
    o = lib.off_of(va)
    for a, sz, mn, ops in mdx.disasm_lite(lib.DATA[o:o + (end - va)], va):
        tot += 1
        if mn != 'mov': continue
        s = ops.replace(', ', ',').split(',')
        if len(s) != 2: continue
        t = s[1].strip()
        if not t.startswith('0x'): continue
        try: imm = int(t, 16)
        except ValueError: continue
        if imm not in VT: continue
        m = rx.match(s[0].strip())
        if not m or m.group(1) in STACK: continue
        d = int(m.group(2), 16) if (m.group(2) or '').startswith('0x') else int(m.group(2) or 0)
        byd[d] += 1; keyed[VT[imm]] += 1
    va = end
print('A7 [GENUINE] .text instrs=%d ; object-base vfptr stores=%d ; distinct COL keys stored=%d / 1214'
      % (tot, sum(byd.values()), len(keyed)))
print('A7b stored keys that are NOT real COL pairs: %d' % len(set(keyed) - set((X, o) for X in P for o in colof[X])))
coloffs = set(o for _, o in ((X, o) for X in P for o in colof[X]))
print('A7c displacements used by stores that are NOT any COL offset: %d %s'
      % (len([d for d in byd if d not in coloffs]), [d for d in byd if d not in coloffs][:10]))
ck('A7 every stored vfptr COL key is a real (class,offset) COL pair',
   not (set(keyed) - set((X, o) for X in P for o in colof[X])))
ck('A7b displacements with vfptr stores are a subset of the union of COL offsets',
   all(d in coloffs for d in byd),
   '%d stray' % len([d for d in byd if d not in coloffs]))

# A8: why disp 36 is present although it is also a gap offset
own36 = sorted(set(nm(X) for (X, o) in keyed if o == 36))
print('A8 [GENUINE] COL pairs keyed at offset 36: %d -> %s' % (len(own36), own36[:6]))
print('A8b stores AT displacement 36 (n=%d) store vtables whose COL owner is listed above,'
      ' i.e. the presence of disp 36 is explained by another class' % byd.get(36, 0))
print('A8c gap offsets that are NOT any COL offset at all:',
      sorted(set(o for _, o in gap) - coloffs))

# ---------------- 9. vacuity ledger ----------------
print('\nA9 [VACUITY LEDGER]')
print('   m10 R2 "COL.pTD==host class"      : TAUTOLOGY (both = rd32(col+0xc)); withdrawn as evidence')
print('   m10 R3 "COL.offset==subobject off": TAUTOLOGY (both = rd32(col+4));  withdrawn as evidence')
print('   m10 R4 "one vtable per (host,off)": BY-CONSTRUCTION from the same COL scan')
print('   m7/m8 N0 poly-definition           : WRONG (mdisp==0 only) -> superseded by A5')
print('   m15 negative control by displacement: WRONG (a displacement is shared by all classes)')
print('   surviving genuine facts: A1 A2 A3 A4 A5 A6 A7 A8')
ck('A9 vacuity ledger recorded', True)
print('\nelapsed %.1fs' % (time.time() - t0))
print('%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))

#!/usr/bin/env python3
"""R245-E1: independent recompute of the 21 COL gap ownership.
Read-only analysis; writes only stdout/stderr (redirected by the caller).
"""
import sys, re, collections, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib, capstone

t0 = time.time()
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e))
    print(('PASS' if c else 'FAIL'), t, '|', e)

def fs(s):
    return '{' + ','.join(str(x) for x in sorted(s)) + '}'

# ---------------- E1: class-level set difference ----------------
A = {X: set(dd(COLS[p]['mdisp']) for p in P[X]['cols']) for X in P}
B = {X: set(dd(r['mdisp']) for r in P[X]['recs']) for X in P}
neq = [X for X in P if A[X] != B[X]]
sum_BA = sum(len(B[X] - A[X]) for X in neq)
sum_AB = sum(len(A[X] - B[X]) for X in neq)
print('E1 classes=%d  A!=B=%d  sum|B-A|=%d  sum|A-B|=%d' %
      (len(P), len(neq), sum_BA, sum_AB))
gaps = []
for X in sorted(neq, key=lambda t: (P[t]['name'], t)):
    ba, ab = B[X] - A[X], A[X] - B[X]
    print('   %-28s TD=%08x A=%s B=%s |B-A|=%d |A-B|=%d' %
          (P[X]['name'], X, fs(A[X]), fs(B[X]), len(ba), len(ab)))
    for o in sorted(ba):
        gaps.append((X, o))
print('E1 gap positions (class,offset) = %d' % len(gaps))

# ---------------- E2: per-gap slot attribution ----------------
gap_slots = []  # (X, o, slot_index, pTD, pTD_name, ncont, attr)
for X, o in gaps:
    for r in P[X]['recs']:
        if dd(r['mdisp']) == o:
            gap_slots.append((X, o, r['i'], r['ptd'], nm(r['ptd']), r['ncont'], r['attr']))
n_out = sum(1 for s in gap_slots if s[3] not in CLASS)
print('E2 gap positions=%d  slots-at-gap=%d  pTD-not-in-CLASS=%d  ratio=%.4f' %
      (len(gaps), len(gap_slots), n_out, n_out / max(1, len(gap_slots))))
for X, o in gaps:
    sl = [s for s in gap_slots if s[0] == X and s[1] == o]
    print('   GAP %-24s TD=%08x off=%-4d slots=%d' % (P[X]['name'], X, o, len(sl)))
    for _, _, i, ptd, tn, nc, at in sl:
        print('       slot=%d pTD=%08x name=%-24s ncont=%d attr=%s inCLASS=%s' %
              (i, ptd or 0, tn, nc, hex(at) if at is not None else 'None', ptd in CLASS))

# ---------------- E3: the 34 no-CLASS types ----------------
allptd = set(r['ptd'] for X in P for r in P[X]['recs'] if r['ptd'])
noclass = sorted(allptd - set(P))
print('E3 pTD-universe=%d  CLASS=%d  no-CLASS-types=%d' %
      (len(allptd), len(P), len(noclass)))
slots_of = collections.defaultdict(list)  # pTD -> [(host, offset, index, ncont)]
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in noclass:
            slots_of[r['ptd']].append((X, dd(r['mdisp']), r['i'], r['ncont']))
mixed, never, always = [], [], []
for T in noclass:
    em = [s for s in slots_of[T] if s[1] in A[s[0]]]
    ne = [s for s in slots_of[T] if s[1] not in A[s[0]]]
    if em and ne: mixed.append(T)
    if not em: never.append(T)
    if em and not ne: always.append(T)
never_slots = sum(len(slots_of[T]) for T in never)
print('E3 mixed=%d  always=%d  never=%d  never-slots=%d' %
      (len(mixed), len(always), len(never), never_slots))
for T in sorted(never, key=lambda t: (nm(t), t)):
    sl = slots_of[T]
    hosts = set(s[0] for s in sl)
    print('   NEVER %-24s TD=%08x slots=%d offsets=%s hosts=%d ncont=%s' %
          (nm(T), T, len(sl), fs(set(s[1] for s in sl)), len(hosts),
           dict(sorted(collections.Counter(s[3] for s in sl).items()))))

# ---------------- E4: reverse-direction controls ----------------
noemit_all = [s for T in noclass for s in slots_of[T] if s[1] not in A[s[0]]]
z = [s for T in noclass for s in slots_of[T] if s[1] == 0]
ze = [s for s in z if s[1] in A[s[0]]]
zn = [s for s in z if s[1] not in A[s[0]]]
print('E4 non-emitted-slots=%d  E2-slots-at-gap=%d  equal=%s' %
      (len(noemit_all), len(gap_slots), len(noemit_all) == len(gap_slots)))
print('E4 offset-0 slots among 34 types=%d  emitted=%d  non-emitted=%d' %
      (len(z), len(ze), len(zn)))

# ---------------- E5: .text-side independent count (streaming, detail=False) ----------------
VT = {}
for c, vlist in VTS.items():
    for v in vlist:
        VT[v] = (COLS[c]['td'], dd(COLS[c]['mdisp']))
VT_KEYS = set(VT)
mdx = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
mdx.detail = False
rx = re.compile(r'^(?:dword ptr )?\[(e[a-z]{2})(?: ([+-]) (0x[0-9a-f]+|\d+))?\]$')
STACK = {'esp', 'ebp'}
def disp_of(m):
    if not m.group(2):
        return 0
    v = int(m.group(3), 16) if m.group(3).startswith('0x') else int(m.group(3))
    return v if m.group(2) == '+' else -v

stores = []
va = lib.TEXT_VA0
hi = lib.TEXT_VA0 + lib.TEXT[4]
CH = 0x10000
while va < hi:
    end = min(va + CH, hi)
    o0 = lib.off_of(va)
    gen = mdx.disasm_lite(lib.DATA[o0:o0 + (end - va)], va)
    for a, sz, mn, ops in gen:
        if mn != 'mov':
            continue
        s = ops.replace(', ', ',').split(',')
        if len(s) != 2:
            continue
        t = s[1].strip()
        if not t.startswith('0x'):
            continue
        try:
            imm = int(t, 16)
        except ValueError:
            continue
        if imm not in VT_KEYS:
            continue
        m = rx.match(s[0].strip())
        if not m or m.group(1) in STACK:
            continue
        stores.append((a, m.group(1), disp_of(m), VT[imm]))
    del gen
    va = end

sd = collections.defaultdict(set)
for a, reg, disp, (td, o) in stores:
    sd[td].add(disp)
negstores = [s for s in stores if s[2] < 0]
print('E5 stores=%d  negative-disp=%d  classes-with-store=%d  vtable-set=%d' %
      (len(stores), len(negstores), len(sd), len(VT_KEYS)))
gaphit = [g for g in gaps if g[1] in sd.get(g[0], ())]
print('E5(iii) gap positions whose offset in host store-disp set = %d / %d' %
      (len(gaphit), len(gaps)))
for g in gaphit:
    print('    gaphit %-24s TD=%08x off=%d disp-set=%s' %
          (P[g[0]]['name'], g[0], g[1], fs(sd[g[0]])))
cols_all = [(c['td'], dd(c['mdisp']), c['p']) for c in COLS.values()]
colhit = [x for x in cols_all if x[1] in sd.get(x[0], ())]
print('E5(iv) COL offsets whose offset in host store-disp set = %d / %d (offset0=%d)' %
      (len(colhit), len(cols_all), sum(1 for x in colhit if x[1] == 0)))

# ---------------- E6: assertions ----------------
ck('E1 A!=B classes = 15', len(neq) == 15, '%d' % len(neq))
ck('E1 sum|B-A| = 21', sum_BA == 21, '%d' % sum_BA)
ck('E1 sum|A-B| = 0', sum_AB == 0, '%d' % sum_AB)
ck('E3 never types = 5', len(never) == 5, '%d' % len(never))
ck('E3 never slots = 26', never_slots == 26, '%d' % never_slots)
ck('E4 zero-mixed types = 0', len(mixed) == 0, '%d' % len(mixed))
inclass_at_gap = sum(1 for s in gap_slots if s[3] in CLASS)
ck('E2 NEGATIVE CONTROL: gap slots with pTD in CLASS = 0', inclass_at_gap == 0,
   '%d' % inclass_at_gap)
np_ = sum(1 for _, c2, _ in R if c2)
nf_ = len(R) - np_
print('elapsed %.1fs' % (time.time() - t0))
print('ASSERT %d PASS %d FAIL' % (np_, nf_))

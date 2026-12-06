"""R241 m17: the record IDENTITY (COMDAT-fold) law -- the real dedup mechanism.

m16's T1 was a script bug (vals are stored in slot order, which is the descending-address
order, so the block ascending must equal reversed(vals[:k])); T3's "reuse source contains X"
hypothesis is refuted.

New, crisp law under test -- MSVC folds identical COMDAT records, so two BCD records are the
same record iff their 6 dwords are identical:
  F1 among the 1002 distinct record addresses, the 6-dword content is pairwise distinct
  F2 within one class's BCA, no two slots carry the same 6-dword content (else they would
     have been folded into one record)
  F3 (ncont, mdisp, pdisp, vdisp, attr, pTD) determines the record: recomputing the fold from
     the tuples alone reproduces the address count 1002
  F4 the mdisp field is a per-class quantity, so a folded record is only reused by classes that
     have the base at the same offset -- verify: for every record, all referrers give it the
     same mdisp (trivially true) AND the record's mdisp equals the depth-consistent offset
  F5 the "numContainedBases" of a folded record equals the number of bases BELOW that base in
     the referring class (i.e. it is a property of the base chain, not of the referrer)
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
allb = sorted(set(v for d in P.values() for v in d['vals'] if v))

def tup(v):
    return tuple(rd32(v + 4 * i) for i in range(6))

R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

# F1
by_t = collections.defaultdict(list)
for v in allb:
    by_t[tup(v)].append(v)
dups = {k: v for k, v in by_t.items() if len(v) > 1}
print('F1 distinct tuples among 1002 records: %d ; colliding tuple groups: %d' % (len(by_t), len(dups)))
ck('F1 record content is pairwise distinct (fold is exact)', not dups,
   'collisions=%d sample=%s' % (len(dups), list(dups.values())[:3]))

# F2
f2bad = []
for td, d in P.items():
    seen = {}
    for i, v in enumerate(d['vals']):
        if not v:
            continue
        t = tup(v)
        if t in seen:
            f2bad.append((P[td]['name'][:30], seen[t], i, hex(v)))
        seen[t] = i
ck('F2 no class lists the same tuple twice', not f2bad, 'bad=%d %s' % (len(f2bad), f2bad[:4]))

# F3: does the tuple (esp. mdisp) vary per referrer? If a base appears at different mdisp in
# different classes it must be a different record. Count how many bases (by pTD) have >1 record.
by_pTD = collections.defaultdict(list)
for v in allb:
    t = tup(v)
    by_pTD[t[0]].append((v, t))
print('F3 bases with >1 record: %d ; record-count histogram by base: %s'
      % (sum(1 for k, v in by_pTD.items() if len(v) > 1),
         dict(sorted(collections.Counter(len(v) for v in by_pTD.values()).items()))))
mx = sorted(by_pTD.items(), key=lambda kv: -len(kv[1]))[:3]
for td, lst in mx:
    nm = (cstr_at(td + 8) or b'?').decode('latin1')[:40]
    print('   %-40s %d records: mdisp=%s' % (nm, len(lst), sorted(set(t[1][2] for t in lst))[:8]))

# F4: for each record, mdisp consistency with referrers' interface offsets
# every referrer must place the base at that mdisp: check pTD-of-record appears in referrer's
# COL list with mdisp matching.
col_mdisp = collections.defaultdict(dict)   # td -> {mdisp: coladdr}
for p_, c in COLS.items():
    col_mdisp[c['td']][rd32(p_ + 4)] = p_
f4ok = f4bad = 0
f4ex = []
for td, d in P.items():
    for v in d['vals']:
        if not v:
            continue
        t = tup(v)
        base_td = rd32(v)
        mdisp = rd32(v + 8)
        if base_td in col_mdisp and mdisp in col_mdisp[base_td]:
            f4ok += 1
        else:
            f4bad += 1
            if len(f4ex) < 6:
                f4ex.append((P[td]['name'][:26], hex(v), hex(base_td), hex(mdisp)))
print('F4 slot references whose (base TD, mdisp) matches a real COL of the base: %d ; no match: %d'
      % (f4ok, f4bad))
print('   examples without COL: %s' % f4ex)

# F5: ncont relation -- does record ncont equal ## of bases below it in the referrer?
spot = collections.Counter()
for td, d in P.items():
    k = len(d['vals'])
    for i, v in enumerate(d['vals']):
        if not v:
            continue
        ncont = rd32(v + 4)
        # hypothesis A: ncont = number of slots after i
        spot[('A', ncont == k - i - 1)] += 1
        # hypothesis B: ncont = number of slots before i
        spot[('B', ncont == i)] += 1
print('F5 ncont hypotheses over all 2615 slot refs:')
for k in sorted(spot):
    print('   %s -> %d' % (k, spot[k]))

# F6: within one class, is slot order = strictly increasing mdisp?
f6 = 0; f6bad = []
for td, d in P.items():
    ms = [rd32(v + 8) for v in d['vals'] if v]
    if all(ms[i] <= ms[i + 1] for i in range(len(ms) - 1)):
        f6 += 1
    elif len(f6bad) < 5:
        f6bad.append((P[td]['name'][:28], ms))
print('F6 classes with non-decreasing mdisp along BCA: %d/954 ; bad=%s' % (f6, len(P), f6bad))
print('\nFAILS=%d / %d' % (sum(1 for t, c, e in R if not c), len(R)))

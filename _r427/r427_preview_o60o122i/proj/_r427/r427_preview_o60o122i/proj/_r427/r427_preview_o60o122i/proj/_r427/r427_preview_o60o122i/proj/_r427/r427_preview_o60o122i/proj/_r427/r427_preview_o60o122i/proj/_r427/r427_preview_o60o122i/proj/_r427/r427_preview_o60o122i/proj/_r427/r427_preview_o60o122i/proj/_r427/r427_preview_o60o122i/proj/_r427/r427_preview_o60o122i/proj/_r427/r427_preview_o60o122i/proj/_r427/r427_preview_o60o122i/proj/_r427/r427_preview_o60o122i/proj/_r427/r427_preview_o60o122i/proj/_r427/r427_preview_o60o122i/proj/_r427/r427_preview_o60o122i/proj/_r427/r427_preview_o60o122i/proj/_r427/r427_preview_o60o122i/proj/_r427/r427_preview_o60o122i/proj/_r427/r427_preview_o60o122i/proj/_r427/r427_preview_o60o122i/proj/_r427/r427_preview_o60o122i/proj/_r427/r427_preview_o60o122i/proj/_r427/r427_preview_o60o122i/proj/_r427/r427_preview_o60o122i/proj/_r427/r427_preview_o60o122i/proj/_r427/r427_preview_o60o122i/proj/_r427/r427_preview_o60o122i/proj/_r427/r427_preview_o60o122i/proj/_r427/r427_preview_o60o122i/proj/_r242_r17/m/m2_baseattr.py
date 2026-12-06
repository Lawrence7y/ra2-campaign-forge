"""R242 m2: CHD attributes semantics via direct-base walk + duplicate-pTD census + 9-exception host search."""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']
DATA = g['DATA']
import bisect as _bs
_rr = []
for n_, sva_, vs_, raw_, rs_, base_ in g['lib'].SECS:
    if rs_: _rr.append((base_, base_ + rs_, raw_ - base_))
_rr.sort(); _rs = [x[0] for x in _rr]
def off_of(va):
    i = _bs.bisect_right(_rs, va) - 1
    if i < 0: return None
    b, e, d = _rr[i]
    if va < b or va >= e: return None
    return va + d

COLofTD = collections.defaultdict(list)
for p, c in COLS.items(): COLofTD[c['td']].append(p)
P = {}
for td, pv in COLofTD.items():
    v0 = [p for p in pv if rd32(p + 4) == 0][0]
    chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    P[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), primary=v0, attr=rd32(chd + 4),
                 vals=[rd32(bca + 4 * i) for i in range(num)], name=COLS[v0]['name'])
def rec_ok(v):
    t = rd32(v)
    if not t or sec_of(t) not in ('.rdata', '.data'): return False
    nm = cstr_at(t + 8)
    if not nm or not nm.startswith(b'.?A'): return False
    nc = rd32(v + 4); m = rd32(v + 8); pd = rd32(v + 0xc)
    return nc is not None and nc <= 64 and pd == 0xffffffff and m is not None and m <= 0x40000
allb = set(v for d in P.values() for v in d['vals'] if v)

print('=== T2 direct-base walk (numContainedBases chain) ===')
direct = {}
bad = []
for td, d in P.items():
    bca, num = d['bca'], d['num']
    i = 1; bases = []
    while i < num:
        r = rd32(bca + 4 * i + 4)
        if r is None or r < 0: bad.append((d['name'], i, r)); break
        bases.append(i); i += r + 1
    direct[td] = bases
print('T2a classes with clean walk = %d/%d ; broken = %s' % (sum(1 for v in direct.values() if v) , len(P), bad[:5]))
x = collections.Counter((P[t]['attr'], len(direct[t])) for t in P)
print('T2b cross-tab attributes x #direct-bases:')
for a in sorted(set(k[0] for k in x)):
    row = sorted((k[1], v) for k, v in x.items() if k[0] == a)
    print('   attr=%d : %s' % (a, row))

print('\n=== T3 duplicate pTD within BCA / multi-mdisp ===')
dupc = collections.Counter(); multi = collections.Counter(); cross = collections.Counter()
dup_examples = []
for td, d in P.items():
    tds = [rd32(v) for v in d['vals'] if v]
    cnt = collections.Counter(tds)
    dups = sum(v - 1 for v in cnt.values() if v > 1)
    # per-pTD mdisp multiplicity from all COLs of this TD
    mm = collections.Counter(COLS[p]['td'] for p in d['cols'])
    n_off = sum(1 for k, v in mm.items() if v > 1)
    cross[(P[td]['attr'], dups > 0, n_off > 0)] += 1
    if dups: dup_examples.append((d['name'], dups, P[td]['attr']))
print('T3a cross-tab attributes x (bca-has-duplicate-pTD) x (pTD-at->1 mdisp):')
for k in sorted(cross): print('   attr=%d dupBCA=%s multiOff=%s -> %d' % (k[0], k[1], k[2], cross[k]))
print('T3b classes with duplicate pTD in BCA: %d ; attr histogram of those = %s'
      % (len(dup_examples), dict(sorted(collections.Counter(a for _, _, a in dup_examples).items()))))
for e in sorted(dup_examples)[:25]: print('     %-46s dups=%d attr=%d' % e)

print('\n=== T4 block partition ===')
B = {}
for td, d in P.items():
    L = []; q = d['bca'] - 0x18
    while rec_ok(q) and q in allb: L.append(q); q -= 0x18
    B[td] = L[::-1]
bc = collections.Counter(q for L in B.values() for q in L)
print('T4a pool=%d covered=%d mult=%s |B| hist=%s'
      % (len(allb), len(bc), sorted(set(bc.values())), dict(sorted(collections.Counter(len(v) for v in B.values()).items()))))

print('\n=== T5/T6 exceptions and their hosts ===')
owner = {}
for td, L in B.items():
    for q in L: owner[q] = td
exc = []
for td, d in P.items():
    v = [q for q in d['vals'] if q]
    idx = []
    for q in B[td]:
        idx.append(v.index(q) if q in v else None)
    k = len(B[td])
    if None in idx or set(idx) != set(range(k)):
        exc.append((d['name'], td, k, tuple(idx)))
print('T6a exception count = %d' % len(exc))
for nm, td, k, idx in sorted(exc):
    d = P[td]
    v = [q for q in d['vals'] if q]
    inb = set(B[td])
    out = [(i, q) for i, q in enumerate(v) if q not in inb]
    print('  -- %s attr=%d bca=0x%06x num=%d |B|=%d slot_idx=%s' % (nm, d['attr'], d['bca'], d['num'], k, idx))
    for i, q in out:
        host = owner.get(q, None)
        hn = P[host]['name'] if host in P else None
        print('       slot%-2d rec=0x%06x delta=%+d host=%s' % (i, q, q - d['bca'], hn))
    # where does B(X) start relative to bca
    if B[td]:
        print('       B(X)[0]=0x%06x (bca-0x%x) ; B(X)[-1]=0x%06x' % (B[td][0], d['bca'] - B[td][0], B[td][-1]))

print('\n=== T7 attribute semantics summary numbers ===')
for a in sorted(set(P[t]['attr'] for t in P)):
    ts = [t for t in P if P[t]['attr'] == a]
    print('attr=%d n=%d  num[min,max]=(%d,%d)  #cols hist=%s  #directbases hist=%s'
          % (a, len(ts), min(P[t]['num'] for t in ts), max(P[t]['num'] for t in ts),
             dict(sorted(collections.Counter(len(P[t]['cols']) for t in ts).items())),
             dict(sorted(collections.Counter(len(direct[t]) for t in ts).items()))))

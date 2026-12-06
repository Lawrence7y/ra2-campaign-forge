"""R241 m13: WHICH ORDER reproduces the physical record arena?  (R240 todo-1, decisive test)

m7: dedup in primary-COL order gives per-class counts summing exactly to 1002 (a partition),
    and 715/728 emitting classes have their new records as ONE contiguous 0x18 run adjacent to
    their own unit (S1 before BCA 688 / S2 after primary COL 27); 13 classes are non-contiguous.
m12: geometry alone cannot delimit a class's block either, because the inter-unit space is one
    continuous record chain (a maximal run can concatenate two classes' emissions).

So the order is the free parameter.  Test candidate orders by two independent scores:
    CONTIG = #emitting classes whose new set is one contiguous 0x18 run
    ADJ    = #emitting classes whose run is exactly [bca-0x18k, bca) or [primary+0x18, ...)
    PART   = #classes whose "when referenced, this class is the first to reference it" is honoured
Orders tested: primary COL, BCA, CHD, TypeDescriptor, COL-of-first-vtable, class name,
               reverse primary (control), name (control).
Also: the definitive per-class statement -- for each class, is its new set address-disjoint from
every other class's new set (partition) -- and the join between the two candidate best orders.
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
allb = set(v for d in P.values() for v in d['vals'] if v)

def slot_ok(v):
    t = rd32(v)
    if not t or sec_of(t) not in ('.rdata', '.data'):
        return False
    nm = cstr_at(t + 8)
    if not nm or not nm.startswith(b'.?A'):
        return False
    nc = rd32(v + 4); m = rd32(v + 8); pd = rd32(v + 0xc)
    return nc is not None and nc <= 64 and pd == 0xffffffff and m is not None and m <= 0x40000

def score(order):
    seen = set(); contig = 0; adj = 0; noncontig = []; offadj = []
    newcnt = 0
    for td in order:
        d = P[td]
        vs = [v for v in d['vals'] if v]
        nw = sorted(v for v in vs if v not in seen)
        seen.update(vs)
        if not nw:
            continue
        newcnt += 1
        ok = all(nw[i + 1] - nw[i] == 0x18 for i in range(len(nw) - 1))
        if ok:
            contig += 1
            if nw[-1] + 0x18 == d['bca'] or nw[0] == d['primary'] + 0x18:
                adj += 1
            elif len(offadj) < 4:
                offadj.append((d['name'][:30], hex(nw[0]), hex(nw[-1])))
        elif len(noncontig) < 4:
            noncontig.append((d['name'][:30], [hex(x) for x in nw][:6]))
    return dict(contig=contig, adj=adj, newcnt=newcnt, total=sum(1 for _ in order),
                non=noncontig, off=offadj, cover=len(seen))

orders = {
    'primary': sorted(P, key=lambda t: P[t]['primary']),
    'bca': sorted(P, key=lambda t: P[t]['bca']),
    'chd': sorted(P, key=lambda t: P[t]['chd']),
    'td': sorted(P, key=lambda t: t),
    'name': sorted(P, key=lambda t: P[t]['name']),
    'rev_primary': sorted(P, key=lambda t: -P[t]['primary']),
    'rev_td': sorted(P, key=lambda t: -t),
    'lastcol': sorted(P, key=lambda t: P[t]['cols'][-1]),
}
print('%-12s %-7s %-6s %-6s %-7s %s' % ('order', 'emit', 'contig', 'adj', 'cover', 'sample non-contig'))
best = None
for k, o in orders.items():
    s = score(o)
    print('%-12s %-7d %-6d %-6d %-7d %s' % (k, s['newcnt'], s['contig'], s['adj'], s['cover'],
                                            s['non'][:2]))
    if k in ('primary', 'bca', 'chd', 'td', 'lastcol') and (best is None or s['contig'] > best[1]):
        best = (k, s['contig'])

print('\nbest order: %s with contig=%d' % best)
s = score(orders[best[0]])
print('  off-adjacent contiguous blocks:', s['off'])
print('  non-contiguous:', s['non'])

# partition sanity for the best order
seen = set(); new = {}
for td in orders[best[0]]:
    vs = [v for v in P[td]['vals'] if v]
    new[td] = set(v for v in vs if v not in seen)
    seen.update(vs)
cnt = collections.Counter(x for S in new.values() for x in S)
print('  partition: %d distinct, multiplicity set %s, union==pool %s'
      % (len(cnt), set(cnt.values()), set(cnt) == allb))
print('  per-class new-size histogram:', dict(sorted(collections.Counter(len(v) for v in new.values()).items())))

# where do the 13-13 exceptions sit in the physical arena relative to their unit?
print('\nexception detail for the best order:')
for td in orders[best[0]]:
    nw = sorted(new[td])
    if len(nw) < 2:
        continue
    if all(nw[i + 1] - nw[i] == 0x18 for i in range(len(nw) - 1)):
        continue
    d = P[td]
    print('  %-44s k=%d own=[%08x..%08x] bca=%08x prim=%08x' %
          (d['name'][:44], len(nw), nw[0], nw[-1], d['bca'], d['primary']))
    for x in nw:
        lo = x - d['bca']
        print('      %08x  rel_to_bca=%+d  %s' % (x, lo, 'adjacent' if abs(lo) <= 0x18 * len(nw) else 'far'))

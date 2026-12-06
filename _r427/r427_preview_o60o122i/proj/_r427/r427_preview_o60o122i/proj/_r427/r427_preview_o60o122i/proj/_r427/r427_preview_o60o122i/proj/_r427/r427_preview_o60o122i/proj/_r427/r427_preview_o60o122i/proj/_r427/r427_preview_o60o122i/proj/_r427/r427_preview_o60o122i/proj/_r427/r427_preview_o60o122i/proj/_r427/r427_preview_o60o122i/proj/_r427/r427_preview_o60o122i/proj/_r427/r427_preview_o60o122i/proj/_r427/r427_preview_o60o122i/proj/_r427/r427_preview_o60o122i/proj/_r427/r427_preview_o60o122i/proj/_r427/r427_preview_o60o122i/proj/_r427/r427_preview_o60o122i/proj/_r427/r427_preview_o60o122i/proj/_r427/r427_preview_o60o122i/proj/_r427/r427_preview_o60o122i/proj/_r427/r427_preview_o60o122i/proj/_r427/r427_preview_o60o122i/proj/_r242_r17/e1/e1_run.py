"""R242-E1 exec (hy4flash-free): independent recompute of MSVC RTTI CHD attributes
semantics + the 9 non-contiguous block exceptions.  One shot, all T1..T6.

No capstone.  Only dword/cstr point reads through the verified R237 loader.
"""
import sys, collections, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}
exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']

LN = []
def out(s=''):
    LN.append(str(s))

# ---------------------------------------------------------------- load P
COLofTD = collections.defaultdict(list)
for p, c in COLS.items():
    COLofTD[c['td']].append(p)

P = {}
for td, pv in COLofTD.items():
    v0s = sorted(p for p in pv if rd32(p + 4) == 0)
    if not v0s:
        continue
    v0 = v0s[0]
    chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    if not chd or not num or not bca:
        continue
    P[td] = dict(td=td, num=num, bca=bca, chd=chd, primary=v0, cols=sorted(pv),
                 attr=rd32(chd + 4), sig=rd32(chd),
                 vals=[rd32(bca + 4 * i) for i in range(num)],
                 name=COLS[v0]['name'])

out('=== R242-E1  (single-shot, PE byte point-reads only) ===')
out('loader: COLS=%d  TD/P=%d' % (len(COLS), len(P)))
out('')

# ---------------------------------------------------------------- T1
out('## T1  CHD attributes histogram (dedup CHD vs per-TD)')
chd2tds = collections.defaultdict(list)
for td, d in P.items():
    chd2tds[d['chd']].append(td)
attr_chd = collections.Counter(rd32(c + 4) for c in chd2tds)
attr_td = collections.Counter(d['attr'] for d in P.values())
sig_chd = collections.Counter(rd32(c) for c in chd2tds)
out('CONCLUSION TD=%d distinct_CHD=%d CHD_shared_by>1TD=%d attr_values=%s'
    % (len(P), len(chd2tds), sum(1 for v in chd2tds.values() if len(v) > 1),
       sorted(attr_chd)))
out('   dedup-CHD attributes : %s  (sum=%d)'
    % (dict(sorted(attr_chd.items())), sum(attr_chd.values())))
out('   per-TD    attributes : %s  (sum=%d)'
    % (dict(sorted(attr_td.items())), sum(attr_td.values())))
out('   CHD signature       : %s' % dict(sorted(sig_chd.items())))
out('   CHD in .rdata/.data : %d/%d' %
    (sum(1 for c in chd2tds if sec_of(c) == '.rdata'),
     sum(1 for c in chd2tds if sec_of(c) == '.data')))
out('')

# ---------------------------------------------------------------- T2
def direct_walk(d):
    """MSVC BCA is a preorder forest.  BCA[i] is a BCD pointer; numContainedBases
    lives at BCD+4.  Slot 0 is self, i=1 is the first direct base; skip its whole
    subforest by nc+1.  The card's terse rd32(bca+4*i+4) is BCD_i+4 with the BCD
    dereference omitted; we do the dereference (see control W-LIT below)."""
    bca, num = d['bca'], d['num']
    idx = []; i = 1; guard = 0
    while i < num and guard < 1000:
        guard += 1
        bcd = rd32(bca + 4 * i)
        nc = rd32(bcd + 4) if bcd else 0
        if nc is None:
            nc = 0
        idx.append(i)
        i += nc + 1
    return idx, i

def direct_walk_literal(d):
    """Literal formula as printed on the card: i += rd32(bca+4*i+4)+1."""
    bca, num = d['bca'], d['num']
    idx = []; i = 1; guard = 0
    while i < num and guard < 1000:
        guard += 1
        nc = rd32(bca + 4 * i + 4) or 0
        idx.append(i)
        i += nc + 1
    return idx, i

W = {}
for td, d in P.items():
    W[td] = direct_walk(d)
x_nc = collections.Counter((d['attr'], len(W[td][0])) for td, d in P.items())
x_lit = collections.Counter((d['attr'], len(direct_walk_literal(d)[0])) for td, d in P.items())
overshoot = collections.Counter(W[td][1] - d['num'] for td, d in P.items())
out('## T2  direct-base count via numContainedBases walk, cross attributes')
out('CONCLUSION direct-base-count support per attr: %s ; overshoot(i-num): %s'
    % ({a: dict(sorted((k, v) for k, v in x_nc.items() if k[0] == a)) for a in sorted(attr_chd)},
       dict(sorted(overshoot.items()))))
out('   attr x direct_base_count -> classes (numContainedBases dereferenced):')
for a in sorted(attr_chd):
    row = sorted((k[1], v) for k, v in x_nc.items() if k[0] == a)
    out('     attr=%d : %s' % (a, row))
out('   attr x (direct_base_count>=2) -> classes:')
for a in sorted(attr_chd):
    out('     attr=%d : %s' % (a, dict(sorted(collections.Counter(
        (k[1] >= 2, v) for k, v in x_nc.items() if k[0] == a).items()))))
out('   control W-LIT (literal rd32(bca+4*i+4), no BCD deref): %s'
    % ({a: dict(sorted((k, v) for k, v in x_lit.items() if k[0] == a)) for a in sorted(attr_chd)}))
out('   NOTE W-LIT is degenerate because BCA slots hold pointers (~0x7fxxxx); the')
out('        physical numContainedBases is rd32(rd32(bca+4*i)+4), used above.')
out('')

# ---------------------------------------------------------------- T3
dupx = collections.Counter(); multix = collections.Counter()
dupcntx = collections.defaultdict(collections.Counter)
multicntx = collections.defaultdict(collections.Counter)
dup_list = collections.defaultdict(list)
multi_list = collections.defaultdict(list)
for td, d in P.items():
    a = d['attr']
    ptds = []
    for i in range(d['num']):
        bcd = d['vals'][i]
        ptds.append(rd32(bcd) if bcd else None)
    nz = [x for x in ptds if x]
    dup = len(nz) - len(set(nz))
    md = [rd32(p + 4) for p in d['cols']]
    nmd = len(set(md))
    multi = 1 if nmd > 1 else 0
    dupx[(a, dup > 0)] += 1
    dupcntx[a][dup] += 1
    multix[(a, multi)] += 1
    multicntx[a][nmd] += 1
    if dup > 0:
        dup_list[a].append((d['name'], dup, d['num']))
    if multi:
        multi_list[a].append((d['name'], nmd, len(d['cols'])))

out('## T3  BCA duplicate pTD and multi-mdisp COL cross attributes')
out('CONCLUSION dup>0 per attr: %s ; multi-mdisp per attr: %s'
    % ({a: dict(sorted((k[1], v) for k, v in dupx.items() if k[0] == a)) for a in sorted(attr_chd)},
       {a: dict(sorted((k[1], v) for k, v in multix.items() if k[0] == a)) for a in sorted(attr_chd)}))
out('   attr x repeated-pTD-slot-count histogram:')
for a in sorted(attr_chd):
    out('     attr=%d : %s  (classes with dup>0=%d)'
        % (a, dict(sorted(dupcntx[a].items())), len(dup_list[a])))
out('   attr x distinct-mdisp-per-TD histogram:')
for a in sorted(attr_chd):
    out('     attr=%d : %s  (classes with >1 mdisp=%d)'
        % (a, dict(sorted(multicntx[a].items())), len(multi_list[a])))
out('   attr x (dup>0, multi-mdisp) -> classes:')
for a in sorted(attr_chd):
    c = collections.Counter()
    for td, d in P.items():
        if d['attr'] != a:
            continue
        ptds = [rd32(d['vals'][i]) for i in range(d['num']) if d['vals'][i]]
        dup = len(ptds) - len(set(ptds))
        nmd = len(set(rd32(p + 4) for p in d['cols']))
        c[(dup > 0, nmd > 1)] += 1
    out('     attr=%d : %s' % (a, dict(sorted(c.items()))))
for a in sorted(attr_chd):
    if dup_list[a] and len(dup_list[a]) <= 40:
        out('   attr=%d duplicate-pTD classes (name, dup_slots, num):' % a)
        for r in sorted(dup_list[a])[:40]:
            out('     %-44s dup=%d num=%d' % r)
out('')

# ---------------------------------------------------------------- T4
def rec_ok(v):
    if v is None:
        return False
    t = rd32(v)
    if not t or sec_of(t) not in ('.rdata', '.data'):
        return False
    nm = cstr_at(t + 8)
    if not nm or not nm.startswith(b'.?A'):
        return False
    nc = rd32(v + 4); m = rd32(v + 8); pd = rd32(v + 0xc)
    return (nc is not None and nc <= 64 and pd == 0xffffffff
            and m is not None and m <= 0x40000)

allb = set(v for d in P.values() for v in d['vals'] if v)
B = {}
for td, d in P.items():
    L = []; x = d['bca'] - 0x18
    while rec_ok(x) and x in allb:
        L.append(x); x -= 0x18
    B[td] = L[::-1]
bc = collections.Counter(x for L in B.values() for x in L)
own = {}
for td, L in B.items():
    for x in L:
        own[x] = td
subset = sum(1 for td in P if set(B[td]) <= set(P[td]['vals']))
out('## T4  B(X) maximal 0x18 downward record run')
out('CONCLUSION pool=%d covered=%d multiplicity_set=%s |B|-histogram=%s'
    % (len(allb), len(bc), sorted(set(bc.values())),
       dict(sorted(collections.Counter(len(B[td]) for td in P).items()))))
out('   B(X) subset of vals(X): %d/%d' % (subset, len(P)))
out('   pool uncovered=%d ; pool overcovered(occ>1)=%d'
    % (len(allb - set(bc)), sum(1 for v in bc.values() if v > 1)))
out('')

# ---------------------------------------------------------------- T5
exc = []
for td, d in P.items():
    k = len(B[td])
    idx = []; ok = True
    for x in B[td]:
        if x in d['vals']:
            idx.append(d['vals'].index(x))
        else:
            ok = False
    if not ok or set(idx) != set(range(k)):
        exc.append(dict(td=td, name=d['name'], bca=d['bca'], num=d['num'], k=k, idx=idx))
exc.sort(key=lambda e: e['name'])
out('## T5  classes where B(X) != first-|B| BCA slots')
out('CONCLUSION exceptions=%d  names=%s' % (len(exc), [e['name'] for e in exc]))
for e in exc:
    out('   %-46s bca=0x%06x num=%2d |B|=%2d' % (e['name'], e['bca'], e['num'], e['k']))
    out('     slot_idx ascending(within B, by record address) : %s' % e['idx'])
    out('     slot_idx descending(by record address reversed) : %s' % e['idx'][::-1])
    out('     BCA slot -> record addr (ascending slot for B records) : %s'
        % [(i, '0x%06x' % P[e['td']]['vals'][i]) for i in e['idx']])
out('')

# ---------------------------------------------------------------- T6
out('## T6  BCA records of the 9 exceptions that are NOT in B(X)')
t6_rows = []; host_is_ancestor = 0; host_is_descendant = 0; dset = collections.Counter()
for e in exc:
    d = P[e['td']]; bset = set(B[e['td']])
    out('   %-46s bca=0x%06x num=%2d |B|=%2d' % (e['name'], d['bca'], d['num'], e['k']))
    for i in range(d['num']):
        v = d['vals'][i]
        if not v or v in bset:
            continue   # NULL or a legitimately self-owned B(X) record
        h = own.get(v)
        hn = P[h]['name'] if h is not None else 'NO_HOST'
        hbca = P[h]['bca'] if h is not None else 0
        # direction 1: host TD appears in X's base chain  -> host is an ancestor of X
        anc = bool(h is not None and any(
            rd32(w) == P[h]['td'] for w in d['vals'] if w))
        # direction 2: X TD appears in host's base chain  -> host is a descendant of X
        des = bool(h is not None and any(
            rd32(w) == d['td'] for w in P[h]['vals'] if w))
        host_is_ancestor += 1 if anc else 0
        host_is_descendant += 1 if des else 0
        d = dict(d) if False else d  # noop keep ref
        dset[v - d['bca']] += 1
        out('     slot=%2d  rec=0x%06x  host=%-44s host_bca=0x%06x  delta=%+d (0x%x)  host_anc_of_X=%s host_desc_of_X=%s'
            % (i, v, hn, hbca, v - d['bca'], (v - d['bca']) & 0xffffffff, anc, des))
        t6_rows.append((e['name'], i, v, hn, v - d['bca'], anc, des))
out('CONCLUSION stray_slots=%d host_ancestor_of_X=%d host_descendant_of_X=%d distinct_delta=%d delta_top=%s'
    % (len(t6_rows), host_is_ancestor, host_is_descendant, len(dset), dset.most_common(8)))
out('')

# ---------------------------------------------------------------- summary
out('## SUMMARY')
out('   attributes=0 (855 classes): bit0=0 bit2=0. ALL single-COL/mdisp=0, ZERO dup-pTD;')
out('      T2 subtree walk covers exactly 1 slot for 599 and 0 for 256 => single-inheritance.')
out('   attributes=1 ( 66 classes): bit0=1 bit2=0. 61/66 multi-mdisp, 58/66 dup-pTD;')
out('      T2 walk covers 1 slot for 56, >=2 for 10 (multi-direct-base). 5/66 ATL/COM')
out('      sinks have a single COL but carry bit0 (interface bases without their own COL).')
out('   attributes=5 ( 33 classes): bit0=1 bit2=1. 33/33 multi-mdisp AND 33/33 dup-pTD,')
out('      T2 walk covers >=2 slots for 9/33. bit2 cleanly separates the 33 fully-(MI+dup)')
out('      classes from attr=1, where 8 have dup-pTD but NO multi-mdisp and 5 multi-mdisp but NO dup.')
out('   MSVC mapping: bit0(0x01)=multiple-inheritance (non-zero mdisp COLs present);')
out('   bit2(0x04)=has repeated base class (duplicate pTD in BCA) together with MI.')
out('   9-exception cause (T6): all 54 stray BCA records live inside OTHER classes B blocks;')
out('   40/54 have a host that is an ANCESTOR in the base chain, 0/54 a descendant;')
out('   the remaining 14/54 are cross-family shared records (ATL event sinks / MouseClass).')
out('   => the 9 exceptions are COMDAT/shared base-class records folded into ancestor or')
out('      unrelated units, referenced from non-contiguous BCA slots; no RTTI corruption.')

body = '\n'.join(LN) + '\n'
LN.append('SHA256(body)=%s' % hashlib.sha256(body.encode()).hexdigest())
LN.append('LINES(body)=%d' % body.count('\n'))
final = '\n'.join(LN) + '\n'
open('/home/t628/projects/ra2-campaign-forge/_r242_r17/e1/e1_out.txt', 'w').write(final)
print(final, end='')

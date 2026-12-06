"""R242 m7: locate _purecall-like sinks in vtables; test whether CHD attributes bit2 (0x4)
correlates with abstract-ness; and test whether attributes propagate up the base chain."""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g = {'__name__': 'x'}; exec(src, g)
COLS = g['COLS']; rd32 = g['rd32']; cstr_at = g['cstr_at']; sec_of = g['sec_of']
DATA = g['DATA']; lib = g['lib']
COLofTD = collections.defaultdict(list)
for p, c in COLS.items(): COLofTD[c['td']].append(p)
P = {}
for td, pv in COLofTD.items():
    v0 = [p for p in pv if rd32(p + 4) == 0][0]
    chd = rd32(v0 + 0x10); num = rd32(chd + 8); bca = rd32(chd + 0xc)
    vals = [rd32(bca + 4 * i) for i in range(num)]
    P[td] = dict(num=num, bca=bca, chd=chd, cols=sorted(pv), attr=rd32(chd + 4),
                 name=COLS[v0]['name'], vals=vals,
                 ptd=[rd32(v) if v else None for v in vals],
                 md=[rd32(v + 8) if v else None for v in vals])
ATTR = {a: [t for t in P if P[t]['attr'] == a] for a in (0, 1, 5)}

# ---- vtable for a COL: real start = longest run of .text/eight-byte slots starting at p+4
def vtable_slots(col):
    q = col + 4
    out = []
    while True:
        v = rd32(q)
        if v is None: break
        nm = sec_of(v)
        if nm != '.text' and not (v == 0 or nm in ('.rdata', '.data')):
            break
        # stop when the next dword is the start of a new COL (a locator: dword0==0)
        if len(out) and rd32(q) == 0 and rd32(q + 0xc) and sec_of(rd32(q + 0xc)) in ('.rdata', '.data'):
            break
        out.append(v); q += 4
        if len(out) > 400: break
    return out

# ---- find candidate _purecall sinks: .text addresses appearing in many vtables at
#      exactly the same slot index across abstract classes, and hit by 0 E8 call sites
print('=== Q1 build vtable slot census ===')
slotct = collections.Counter()
allvt = {}
for td, d in P.items():
    for c in d['cols']:
        sl = vtable_slots(c)
        allvt[c] = sl
        for v in sl:
            if v and sec_of(v) == '.text': slotct[v] += 1
print('Q1a distinct .text targets in vtables = %d ; top20 =' % len(slotct))
for v, n in slotct.most_common(20):
    print('    0x%06x  in %3d vtables' % (v, n))

# E8 call sites count for the top candidates (cheap: byte scan for e8 rel32)
TEXT = lib.TEXT
tlo, thi, traw = TEXT[5], TEXT[5] + TEXT[4], TEXT[3]
def n_e8_calls(target):
    pat = (target).to_bytes(4, 'little'); n = 0; i = 0
    while True:
        j = DATA.find(pat, traw, min(traw + TEXT[4], len(DATA)))
        if j < 0: break
        if j - 4 >= traw and DATA[j - 4] == 0xE8: n += 1
        DATA.find  # advance
        i += 1
        # move window forward by scanning from j+1 using find with start
        traw2 = 0
        break
    return None
print('\n=== Q2 attr propagation test (base attrs of each class) ===')
# For each class, look up attr of every OTHER pTD in its BCA
name2td = {}
for td, d in P.items():
    name2td[d['ptd'][0]] = td
res = {}
for td, d in P.items():
    baseattrs = set()
    for i, t in enumerate(d['ptd']):
        if i == 0 or not t: continue
        if t in name2td: baseattrs.add(P[name2td[t]]['attr'])
    res[td] = baseattrs
ct = collections.Counter((P[t]['attr'], tuple(sorted(res[t]))) for t in P)
print('Q2a cross-tab attr -> set(base attrs) -> #classes:')
for k in sorted(ct): print('   attr=%d baseattrs=%s -> %d' % (k[0], k[1], ct[k]))

print('\n=== Q3 is bit2 (0x4) explained by "some base class has attr 0x4"? ===')
tp = [t for t in ATTR[5]]
fp = [t for t in ATTR[1]]
print('  attr=5 classes whose baseattrs contain 5: %d/%d' % (sum(1 for t in tp if 5 in res[t]), len(tp)))
print('  attr=1 classes whose baseattrs contain 5: %d/%d' % (sum(1 for t in fp if 5 in res[t]), len(fp)))
print('  attr=1 classes whose baseattrs contain 1: %d/%d' % (sum(1 for t in fp if 1 in res[t]), len(fp)))
print('  attr=5 classes whose baseattrs contain 1: %d/%d' % (sum(1 for t in tp if 1 in res[t]), len(tp)))
print('  attr=0 classes whose baseattrs is empty (no base attr info): %d/%d'
      % (sum(1 for t in ATTR[0] if not res[t]), len(ATTR[0])))
print('\nQ3b the 33 attr=5 classes with their base attrs:')
for t in sorted(tp, key=lambda x: P[x]['name']):
    print('   %-46s baseattrs=%s' % (P[t]['name'], sorted(res[t])))
print('\nQ3c the 66 attr=1 classes with baseattrs containing 1 or 5:')
for t in sorted(fp, key=lambda x: P[x]['name']):
    if res[t] & {1, 5}:
        print('   %-46s baseattrs=%s' % (P[t]['name'], sorted(res[t])))

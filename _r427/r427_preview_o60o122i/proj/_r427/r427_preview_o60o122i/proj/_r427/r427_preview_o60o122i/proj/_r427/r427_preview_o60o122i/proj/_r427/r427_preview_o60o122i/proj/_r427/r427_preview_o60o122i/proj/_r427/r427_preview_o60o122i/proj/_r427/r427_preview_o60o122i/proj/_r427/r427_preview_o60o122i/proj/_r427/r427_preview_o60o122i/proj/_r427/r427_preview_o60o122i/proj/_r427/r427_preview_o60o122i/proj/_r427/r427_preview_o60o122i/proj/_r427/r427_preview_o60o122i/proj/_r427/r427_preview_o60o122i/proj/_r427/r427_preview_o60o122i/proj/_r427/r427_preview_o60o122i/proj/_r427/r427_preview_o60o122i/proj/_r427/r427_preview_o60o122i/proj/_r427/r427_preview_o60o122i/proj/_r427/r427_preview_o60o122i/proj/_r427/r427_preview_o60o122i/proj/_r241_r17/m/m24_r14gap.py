"""R241 m24: explain the 205 gaps with remainder 0x14 and close the tiling law.

m22 (corrected pad handling) gives: unit = [bca, max(cols)+0x14); gap to the next unit's bca is
0x18*k for 748 units and 0x18*k + 0x14 for 205 units.

Fix hypothesis: the LAST 0x14 of those units is a locator that my COL predicate rejects because
its signature or pCHD is not the shape m3_layout requires -- but byte-wise it is still a
CompleteObjectLocator.  This script:
  A1 dumps one rem==20 case byte by byte with labels
  A2 tests whether the dword at max(cols)+0x14 is a valid *alternative* locator
     (signature 0, +0xc -> .?A TypeDescriptor, +0x10 -> CHD)
  A3 recounts locators with BOTH predicates and reports the new total (expect 1214 + 205 = 1419
     only if all 205 are additional locators; otherwise more/less)
  A4 with the extended locator set, redoes the tiling and the record-per-gap census
  A5 identity test: is the 205 set == the set R240 called "walk terminates at a CHD pBCA slot"?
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

order = sorted(P, key=lambda t: P[t]['bca'])
cases = []
prev_end = None
for td in order:
    d = P[td]
    if prev_end is not None:
        gap = d['bca'] - prev_end
        if gap % 0x18 == 0x14:
            cases.append((td, prev_end, d['bca'], gap))
    prev_end = max(d['cols']) + 0x14
print('A1 gaps with remainder 0x14: %d' % len(cases))
td, a, b, gap = cases[0]
d = P[td]
print('=== case: previous unit ends %08x ; next bca %08x ; gap %d ; next = %s'
      % (a, b, gap, d['name'][:44]))
for x in range(max(d['cols']) - 0x28, b + 8, 4):
    v = rd32(x)
    s = sec_of(v) or ''
    name = ''
    if v and s in ('.rdata', '.data'):
        nm = cstr_at(v + 8)
        if nm and nm.startswith(b'.?A'):
            name = ' => .?A %s' % nm.decode('latin1')[:40]
    print('   %08x  %08x  %-10s%s' % (x, v or 0, s, name))

# A2: alternative locator test at unit_end
alt = 0; altlist = []
for td2, a2, b2, g2 in cases:
    q = a2
    sig = rd32(q); td_p = rd32(q + 0xc); chd_p = rd32(q + 0x10)
    ok = sig == 0 and sec_of(td_p) in ('.rdata', '.data') and (cstr_at(td_p + 8) or b'').startswith(b'.?A') \
         and sec_of(chd_p) in ('.rdata', '.data') and (rd32(chd_p + 8) or 0) in range(1, 65)
    if ok:
        alt += 1
        if len(altlist) < 5:
            altlist.append((hex(q), (cstr_at(td_p + 8) or b'?').decode('latin1')[:34]))
print('A2 the extra 0x14 at unit_end is itself a valid locator: %d / %d  e.g. %s'
      % (alt, len(cases), altlist))

# A3/A4: extended locator set
EXT = dict(COLS)
for td2, a2, b2, g2 in cases:
    q = a2
    sig = rd32(q); td_p = rd32(q + 0xc); chd_p = rd32(q + 0x10)
    if sig == 0 and sec_of(td_p) in ('.rdata', '.data') and (cstr_at(td_p + 8) or b'').startswith(b'.?A') \
       and sec_of(chd_p) in ('.rdata', '.data'):
        EXT.setdefault(q, dict(p=q, mdisp=rd32(q + 4), td=td_p, chd=chd_p,
                               num=rd32(chd_p + 8), bca=rd32(chd_p + 0xc),
                               name=(cstr_at(td_p + 8) or b'?').decode('latin1')))
print('A3 locator count: base=%d extended=%d' % (len(COLS), len(EXT)))
extra_tds = collections.Counter(EXT[q]['td'] for q in EXT if q not in COLS)
print('A3 locators added per TD: %s' % dict(sorted(collections.Counter(extra_tds.values()).items())))
print('A3 sample added locators:', [(hex(q), EXT[q]['name'][:30], hex(EXT[q]['mdisp'])) for q in list(EXT)[-4:]])

# A4 tiling with the extended locator ends
endx = {}
for td2 in P:
    ps = [q for q in EXT if EXT[q]['td'] == P[td2]['vals'] and False]
for td2 in P:
    ps = [q for q in EXT if EXT[q]['td'] == td2]
    endx[td2] = (max(ps) if ps else P[td2]['primary']) + 0x14
prev = None; sizes = collections.Counter(); rem = collections.Counter()
for td2 in order:
    if prev is not None:
        gp = P[td2]['bca'] - prev
        rem[gp % 0x18] += 1
        sizes[gp // 0x18] += 1
    prev = endx[td2]
print('A4 with extended ends: remainder census=%s' % dict(rem))
print('A4 records per gap histogram=%s sum=%d pool=%d'
      % (dict(sorted(sizes.items())), sum(k * v for k, v in sizes.items()), len(allb)))

# A5: R240's 205 walk terminations
def walk(td2):
    d2 = P[td2]
    S = set(d2['cols']) | set(v for v in d2['vals'] if v)
    q = d2['bca'] - 0x18
    while q in S:
        q -= 0x18
    return q
chdslot = set()
for td2 in P:
    q = walk(td2)
    if q not in COLS:
        t = rd32(q)
        if t and sec_of(t) in ('.rdata', '.data'):
            chdslot.add(td2)
print('A5 classes whose walk stops at a non-COL dword pointing into image: %d' % len(chdslot))
cset = set(c[0] for c in cases)
print('A5 overlap with the 205 rem==0x14 units: %d ; only-in-walk=%d ; only-in-rem=%d'
      % (len(cset & chdslot), len(chdslot - cset), len(cset - chdslot)))

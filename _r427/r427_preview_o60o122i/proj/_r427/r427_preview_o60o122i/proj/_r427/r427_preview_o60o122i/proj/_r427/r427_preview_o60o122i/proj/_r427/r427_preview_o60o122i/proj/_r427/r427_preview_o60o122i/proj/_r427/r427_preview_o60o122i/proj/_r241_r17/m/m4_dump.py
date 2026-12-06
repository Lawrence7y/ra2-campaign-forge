"""R241 m4: raw annotated dump of the RTTI region head, to read the emission layout directly.

m3 disproved the "records follow their own COL" model: 287/340 gap records are foreign to the
preceding class, and 2875 of 2615 BCA references are to records placed elsewhere.

So we read the bytes instead of theorising.  Every dword in the window is labelled:
  TD     type descriptor (name follows at +8, starts with .?A)
  CHD    class hierarchy descriptor (pointed to by a COL at +0x10)
  BCA    base class array (pointed to by a CHD at +0xc)
  COL    complete object locator (signature 0, pTD in image, .?A name, valid CHD)
  BCD    base class descriptor record (referenced by some BCA)
  VT     vtable (array of .text code pointers, target of a COL-1 marker elsewhere)
  CODE   .text pointer
  other  numeric / pointer to elsewhere
Also prints, per class in address order, its BCA slot values labelled with the record's
pTD name, so the emission order can be read off the record VALUES.
Checks
  D0 every pool record address is reachable by walking .rdata dwords (sanity of the pool set)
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
CHDS = set(d['chd'] for d in P.values())
BCAS = set(d['bca'] for d in P.values())
TDS = set(P)
recnames = {}
for v in allb:
    t = rd32(v)
    recnames[v] = cstr_at(t + 8).decode('latin1') if t and cstr_at(t + 8) else '?'

def label(va, val):
    if val is None:
        return '??'
    if val in COLS:
        return 'COL  %s' % COLS[val]['name'][:44]
    if val in CHDS:
        return 'CHD  owner=%s' % next((P[t]['name'][:28] for t in P if P[t]['chd'] == val), '?')
    if val in BCAS:
        return 'BCA  owner=%s' % next((P[t]['name'][:28] for t in P if P[t]['bca'] == val), '?')
    if val in allb:
        return 'BCD  pTD=%s' % recnames.get(val, '?')[:44]
    if val in TDS:
        return 'TD   %s' % P[val]['name'][:44]
    if lib.sec_of(val) == '.text':
        return 'CODE %08x' % val
    if val == 0:
        return '0'
    if val == 0xffffffff:
        return '-1'
    if val and lib.sec_of(val):
        return 'ptr(%s)' % lib.sec_of(val)
    return 'num %d' % val

LO, HI = 0x7fa4b0, 0x7fa800
print('=== annotated dump %08x..%08x ===' % (LO, HI))
for a in range(LO, HI, 4):
    v = rd32(a)
    print('%08x  %08x  %s' % (a, v if v is not None else 0, label(a, v)))

print('\n=== per-class unit (first 10 in address order) ===')
order = sorted(P, key=lambda td: P[td]['primary'])
for td in order[:10]:
    d = P[td]
    print('%s  td=%08x bca=%08x chd=%08x col=%08x num=%d' %
          (d['name'][:50], td, d['bca'], d['chd'], d['primary'], d['num']))
    for i, v in enumerate(d['vals']):
        print('    slot%d %08x -> %s' % (i, v, label(d['bca'], v)))

# D0: is every pool record address reachable as a dword value in .rdata/.data?
reach = set()
for n in ('.rdata', '.data'):
    lo, hi = g['SEC'][n]
    for a in range(lo, hi - 4, 4):
        v = rd32(a)
        if v in allb:
            reach.add(v)
print('\nD0 pool records reachable as dword values: %d / %d' % (len(reach), len(allb)))

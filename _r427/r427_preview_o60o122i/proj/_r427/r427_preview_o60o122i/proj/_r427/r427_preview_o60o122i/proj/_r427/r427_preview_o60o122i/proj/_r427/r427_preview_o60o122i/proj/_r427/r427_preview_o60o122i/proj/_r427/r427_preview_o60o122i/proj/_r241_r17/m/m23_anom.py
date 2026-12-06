"""R241 m23: dump the four anomaly gaps of the arena tiling, dword by dword, and classify.

m22 with unit end = max(cols)+0x14 leaves 94 gaps whose record run does not equal B(next) and
260 records' worth of unexplained space.  Dump the gap contents for 4 representative units so the
tiling can be read off bytes instead of guessed: every dword labelled.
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
CHDS = {d['chd']: t for t, d in P.items()}
BCAS = {d['bca']: t for t, d in P.items()}

def label(v):
    if v is None: return '??'
    if v in COLS: return 'COL ' + COLS[v]['name'][:38]
    if v in CHDS: return 'CHD ' + P[CHDS[v]]['name'][:34]
    if v in BCAS: return 'BCA ' + P[BCAS[v]]['name'][:34]
    if v in allb:
        t = rd32(v)
        return 'BCD pTD=' + ((cstr_at(t + 8) or b'?').decode('latin1')[:38] if t else '?')
    if v in P: return 'TD ' + P[v]['name'][:38]
    s = sec_of(v)
    if s == '.text': return 'CODE'
    if v == 0: return '0'
    if v == 0xffffffff: return '-1'
    if s: return 'ptr(%s)' % s
    return 'num %d' % v

order = sorted(P, key=lambda t: P[t]['bca'])
prev_end = None
cases = []
for td in order:
    d = P[td]
    if prev_end is not None:
        gap = d['bca'] - prev_end
        if gap > 0:
            k = (gap - 4) // 0x18 if prev_end % 8 == 4 else gap // 0x18
            recs = [prev_end + (4 if prev_end % 8 == 4 else 0) + 0x18 * j for j in range(max(k, 0))]
            real = sum(1 for r in recs if r in allb)
            if real != len(recs) or gap % 0x18 == 4:
                cases.append((td, prev_end, d['bca'], gap, len(recs), real))
    prev_end = max(d['cols']) + 0x14

print('anomalous gaps: %d ; first 4 dumps' % len(cases))
for td, a, b, gap, k, real in cases[:4]:
    print('\n=== gap %08x..%08x (gap=%d, %d slots, %d real) before %s'
          % (a, b, gap, k, real, P[td]['name'][:44]))
    for x in range(a, b, 4):
        print('   %08x  %08x  %s' % (x, rd32(x) or 0, label(rd32(x))))

# aggregate: classify each anomalous gap's extra slots
print('\n=== aggregate classification of the extra slots ===')
kind = collections.Counter()
for td, a, b, gap, k, real in cases:
    for x in range(a, b, 4):
        v = rd32(x)
        if v in allb:
            kind['record'] += 1
        elif v in COLS:
            kind['col'] += 1
        elif v in CHDS:
            kind['chd'] += 1
        elif v in BCAS:
            kind['bca'] += 1
        elif v == 0:
            kind['zero'] += 1
        elif v == 0xffffffff:
            kind['minus1'] += 1
        else:
            kind['other'] += 1
print('   dword kinds inside anomalous gaps:', dict(kind))

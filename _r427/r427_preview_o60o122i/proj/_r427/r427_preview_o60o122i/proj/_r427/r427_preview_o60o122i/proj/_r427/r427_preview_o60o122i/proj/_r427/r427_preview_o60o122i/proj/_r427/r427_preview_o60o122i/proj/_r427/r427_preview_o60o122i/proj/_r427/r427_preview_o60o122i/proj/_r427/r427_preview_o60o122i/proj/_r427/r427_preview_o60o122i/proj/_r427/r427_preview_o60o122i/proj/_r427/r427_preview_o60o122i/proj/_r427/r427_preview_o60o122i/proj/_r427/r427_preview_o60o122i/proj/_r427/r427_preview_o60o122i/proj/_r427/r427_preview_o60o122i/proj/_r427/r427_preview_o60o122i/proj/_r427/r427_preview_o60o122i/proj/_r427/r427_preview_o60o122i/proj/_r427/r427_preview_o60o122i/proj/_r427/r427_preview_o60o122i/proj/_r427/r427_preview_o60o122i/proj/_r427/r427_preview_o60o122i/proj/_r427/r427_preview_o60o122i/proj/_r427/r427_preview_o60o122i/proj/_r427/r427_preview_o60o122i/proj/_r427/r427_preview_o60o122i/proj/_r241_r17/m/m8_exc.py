"""R241 m8: the 13 exceptions to the contiguous-new-run law (E2 in m7), dumped in full.

m7 law: k(X) = own BCA values not referenced by any lower-primary class; the k new records are
physically the k-record 0x18 run immediately before X's BCA (S1, 688) or right after X's
primary COL (S2, 27); 226 classes emit nothing; 13 classes emit a NON-contiguous set.

For each of the 13 we print the whole BCA slot list with, per slot, whether it is new and where
the class's primary/other COLs and the record's physical address sit, to find the second shape.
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

order = sorted(P, key=lambda t: P[t]['primary'])
seen = set(); newset = {}; wasseen = {}
for td in order:
    vs = [v for v in P[td]['vals'] if v]
    newset[td] = [v for v in vs if v not in seen]
    wasseen[td] = set(seen)
    seen.update(vs)

def tdn(v):
    t = rd32(v)
    return (cstr_at(t + 8) or b'?').decode('latin1') if t else '?'

bad = []
for td in order:
    nw = sorted(newset[td])
    if len(nw) < 2:
        continue
    if any(nw[i + 1] - nw[i] != 0x18 for i in range(len(nw) - 1)):
        bad.append(td)
print('non-contiguous new sets: %d\n' % len(bad))
for td in bad:
    d = P[td]
    print('=== %s' % d['name'])
    print('    td=%08x bca=%08x chd=%08x primary=%08x num=%d  cols=%s' %
          (td, d['bca'], d['chd'], d['primary'], d['num'], [hex(x) for x in d['cols']]))
    print('    unit header bytes:')
    for a in range(d['bca'], d['bca'] + 4 * d['num'] + 0x28, 4):
        v = rd32(a)
        tag = ''
        if a < d['bca'] + 4 * d['num']:
            tag = 'BCA[%d]' % ((a - d['bca']) // 4)
        print('      %08x %08x %-8s %s' % (a, v or 0, tag,
              ('NEW ' if v in newset[td] else ('seen' if v in wasseen[td] else ''))
              + (' pTD=' + tdn(v) if v in seen else '')))
    nw = sorted(newset[td])
    print('    new set: %s' % [hex(x) for x in nw])
    gaps = [nw[i + 1] - nw[i] for i in range(len(nw) - 1)]
    print('    new-set strides: %s' % [hex(x) for x in gaps])
    # who owns the intermediate addresses?
    for i in range(len(nw) - 1):
        a = nw[i] + 0x18
        while a < nw[i + 1]:
            print('      between: %08x pTD=%s' % (a, tdn(a)))
            a += 0x18
    print()
print('total exceptions=%d' % len(bad))

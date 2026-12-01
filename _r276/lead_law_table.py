# -*- coding: utf-8 -*-
"""R276 authoritative law table. Both keys x two criteria x both domains, so the
report can state exactly which published figure came from which definition.

keys      : root-reg (resolve lea/mov alias to the root register, accumulate bias)
            raw-reg  (use the base register as literally written in the store)
criteria  : EQUAL     every site satisfies disp+bias == COL+4   (semantic law)
            CONSIST   every site in the group has the SAME (disp+bias-COL+4) delta
"""
import sys, collections
sys.path.insert(0, '_r275')
src = open('_r275/LAW_FINAL3.py').read().split('\nres=[]')[0]
g = {}
exec(src.replace("open('_r275", "#"), g)
B, dwv, COLS, VTS, FAM, stores, resolve = (g['B'], g['dw'], g['COLS'], g['VTS'],
                                           g['FAM'], g['stores'], g['resolve'])

res = []
for (i, a, reg, disp, v) in stores:
    if reg == 'esp':
        continue
    t = resolve(i, reg)
    root, bias = (reg, 0) if t is None else t
    res.append(dict(i=i, a=a, root=root, bias=bias, disp=disp, v=v, reg=reg))

OUT = []
OUT.append('S0 non-esp stores = %d ; of those, sites whose base register was rewritten '
           '(root != raw) = %d'
           % (len(res), sum(1 for r in res if r['root'] != r['reg'])))

for regtag, regf in (('root-reg', lambda r: r['root']), ('raw-reg', lambda r: r['reg'])):
    for dom, f in (('multi-COL', lambda n: len(FAM[n]) > 1),
                   ('single-COL', lambda n: len(FAM[n]) <= 1)):
        GRP = collections.defaultdict(list)
        for r in res:
            GRP[(r['a'] >> 12, regf(r), COLS[VTS[r['v']]]['name'])].append(r)
        tot = eq = cons = 0
        for k, gg in GRP.items():
            if len(gg) < 2 or not f(k[2]):
                continue
            tot += 1
            deltas = [r['disp'] + r['bias'] - COLS[VTS[r['v']]]['off'] for r in gg]
            eq += (all(x == 0 for x in deltas))
            cons += (len(set(deltas)) == 1)
        OUT.append('S1 key=%-8s dom=%-10s groups=%-4d EQUAL=%-4d (viol %-4d) CONSIST=%-4d (viol %-4d)'
                   % (regtag, dom, tot, eq, tot - eq, cons, tot - cons))

# site level under root-reg / EQUAL, listing the residual violation groups
GRP = collections.defaultdict(list)
for r in res:
    GRP[(r['a'] >> 12, r['root'], COLS[VTS[r['v']]]['name'])].append(r)
bad = []
for k, gg in GRP.items():
    if len(gg) < 2:
        continue
    deltas = [r['disp'] + r['bias'] - COLS[VTS[r['v']]]['off'] for r in gg]
    if not all(x == 0 for x in deltas):
        bad.append((k, len(FAM[k[2]]), [(hex(r['a']), r['root'], r['reg'], r['disp'], r['bias'],
                                         COLS[VTS[r['v']]]['off'], r['disp'] + r['bias'] - COLS[VTS[r['v']]]['off'])
                                        for r in gg]))
OUT.append('S2 residual EQUAL violation groups (root-reg, any family): %d' % len(bad))
OUT.append('S2   of which single-COL families: %d ; multi-COL: %d'
           % (sum(1 for b in bad if b[1] <= 1), sum(1 for b in bad if b[1] > 1)))
for b in sorted(bad, key=lambda x: -x[1])[:12]:
    OUT.append('   %s famsize=%d %s' % (b[0], b[1], b[2][:6]))
# classify residual sites by the register that was rewritten
cls = collections.Counter()
for b in bad:
    for s in b[2]:
        cls[(s[1], s[2], 'rewritten' if s[1] != s[2] else 'as-written')] += 1
OUT.append('S3 residual sites by (root,raw,kind): %s' % (cls.most_common(12),))
open('_r276/lead_law_table.txt', 'w').write('\n'.join(OUT) + '\n')
print('\n'.join(OUT))

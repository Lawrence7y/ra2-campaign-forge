#!/usr/bin/env python3
# R275-D A2 reverse control using raw COL names as family key - read only
import json, struct, collections
exec(open('/home/t628/projects/ra2-campaign-forge/_r275/d_a12.py').read().split("print('\\n== A1 census")[0])

cols = scan_col(0x7f9594)
vts = scan_vt(cols)
S = json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))
withvt = [c for c in S['classes'].values() if c.get('vtable_va') and c.get('col_va')]
print('COL', len(cols), 'VT', len(vts), 'sym', len(withvt))

fam = collections.defaultdict(list)
for va, (td, nm, off) in cols.items():
    fam[nm].append(va)
for k in fam: fam[k].sort()
print('families', len(fam), 'multi', sum(1 for v in fam.values() if len(v) > 1))

# sanity: every col_va is a scanned COL, and its raw name family exists
bad = [c['name'] for c in withvt if int(c['col_va'], 16) not in cols]
print('col_va not in COL scan:', len(bad))

minhit = minsame = 0
rows = []
for c in withvt:
    col = int(c['col_va'], 16); vt = int(c['vtable_va'], 16)
    nm = cols[col][1]; f = fam[nm]
    rows.append((c['name'], nm, vt, col, f))
    if f[0] == col: minhit += 1
print('col_va == family min-address COL:', minhit, '/', len(withvt))

# relationship for the 88 unequal
uneq = [(n, nm, vt, col, f) for (n, nm, vt, col, f) in rows if rd32(vt - 4) != col]
print('unequal count', len(uneq))
pat = collections.Counter()
for n, nm, vt, col, f in uneq:
    back = rd32(vt - 4)
    poscol = f.index(col) if col in f else -1
    posback = f.index(back) if back in f else -1
    pat[(len(f), poscol, posback, cols[col][2], cols[back][2])] += 1
print('pattern (famsize, pos(col_va), pos(vt-4), off(col_va), off(vt-4)) -> count :')
for k, v in pat.most_common(12):
    print('   ', k, v)
print('unequal sample:')
for n, nm, vt, col, f in uneq[:4]:
    print('  ', n, 'vt', hex(vt), 'col_va', hex(col), 'vt-4', hex(rd32(vt - 4)), 'family', [hex(x) + '=off%d' % cols[x][2] for x in f])

# For the 866 equal: is col_va the family-min?
eqrows = [(n, nm, vt, col, f) for (n, nm, vt, col, f) in rows if rd32(vt - 4) == col]
print('equal rows', len(eqrows), 'of which col_va==family min:', sum(1 for r in eqrows if r[4][0] == r[3]))
print('equal rows, family size dist:', collections.Counter(len(r[4]) for r in eqrows).most_common(5))

# global claim check: for EVERY family, is its min-address COL referenced by vt-4 of some vtable?
backset = collections.Counter()
for c in withvt: backset[rd32(int(c['vtable_va'], 16) - 4)] += 1
allmin = [f[0] for f in fam.values()]
print('families whose min COL never appears as vt-4 among symbols:', sum(1 for m in allmin if backset[m] == 0))
print('total distinct vt-4 among 954 symbols:', len(backset))

#!/usr/bin/env python3
# R275-D A2 reverse-control with normalized class names - read only
import hashlib, json, struct, collections
exec(open('/home/t628/projects/ra2-campaign-forge/_r275/d_a12.py').read().split("print('\\n== A1 census")[0])

cols = scan_col(0x7f9594)
vts = scan_vt(cols)
print('COL', len(cols), 'VT', len(vts))

def norm(nm):
    n = nm
    if n.startswith('.?AV'): n = n[4:]
    elif n.startswith('?AV'): n = n[3:]
    elif n.startswith('.?AU'): n = n[4:]
    if n.endswith('@@'): n = n[:-2]
    return n

fam = collections.defaultdict(list)
for va, (td, nm, off) in cols.items():
    fam[norm(nm)].append(va)
print('normalized families', len(fam), 'multi', sum(1 for v in fam.values() if len(v) > 1), 'max', max(len(v) for v in fam.values()))
# per family: how many COLs have offset field 0
z = collections.Counter(sum(1 for va in vs if cols[va][2] == 0) for vs in fam.values())
print('per-family count of COL-with-offset0:', dict(z))

S = json.load(open('/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json'))
withvt = [c for c in S['classes'].values() if c.get('vtable_va') and c.get('col_va')]
print('symbols with vt+col', len(withvt))
nm_missing = [c for c in withvt if norm(c['name']) not in fam]
print('symbols names not found in COL families:', len(nm_missing), [c['name'] for c in nm_missing[:5]])

hit = miss = hit_maxaddr = 0
miss_rows = []
for c in withvt:
    n = norm(c['name']); col = int(c['col_va'], 16)
    if n not in fam: continue
    if min(fam[n]) == col: hit += 1
    else:
        miss += 1
        miss_rows.append((c['name'], hex(col), 'fam', [hex(x) for x in sorted(fam[n])]))
print('col_va == family-MIN COL:', hit, '/', len(withvt), 'miss', miss)
print('miss sample:', miss_rows[:4])

# also: is col_va always the smallest-address COL *overall* for that name, and is its offset 0?
off0 = 0
for c in withvt:
    n = norm(c['name']); col = int(c['col_va'], 16)
    if n in fam and cols[col][2] == 0: off0 += 1
print('col_va has offset field 0:', off0, '/', len(withvt))

# reverse direction: which COLs in scan are NOT selected by any symbol?
sel = set(int(c['col_va'], 16) for c in withvt)
un = sorted(v for v in cols if v not in sel)
print('COL in scan not used as col_va:', len(un))
print('  of those, offset==0:', sum(1 for v in un if cols[v][2] == 0))
print('  offsets:', collections.Counter(cols[v][2] for v in un).most_common(8))
print('  sample:', [(hex(v), cols[v][1], 'off=%d' % cols[v][2]) for v in un[:5]])

# vtable count vs COL: are all 1214 vtables covered by symbols?
vsyms = set(int(c['vtable_va'], 16) for c in withvt)
print('VT in scan not in symbols:', len([v for v in vts if v not in vsyms]))
print('symbols vtable_va not in scan:', len([v for v in vsyms if v not in vts]))

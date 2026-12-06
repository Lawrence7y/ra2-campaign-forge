"""R236 m2: for the 88 mismatched symbol vtables, compare the two COLs' mdisp/pcd/td/chd
and check the store sites to decide which COL actually describes vt.
Controls: the 866 non-mismatched ones must show dword(vt-4)==col_va and store disp consistency.
"""
import sys, json, collections, csv
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
D = lib.dword
BASE = lib.BASE

d = json.load(open(BASE + '/out/reverse/symbols.json'))
CL = d['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x

def col(p):
    if not p or not lib.in_image(p, 0x18):
        return None
    sig, mdisp, pcd, td, chd = D(p), D(p + 4), D(p + 8), D(p + 0xc), D(p + 0x10)
    if sig != 0:
        return None
    nm = lib.cstr(td + 8, 128) if td and lib.sec_of(td) in ('.rdata', '.data') else None
    if not nm or not nm.startswith(b'.?A'):
        return None
    return dict(sig=sig, mdisp=mdisp, pcd=pcd, td=td, chd=chd, name=nm.decode('latin1'))

# stores: site vt disp mdisp td vfc cls bucket text
stores = collections.defaultdict(list)
with open(BASE + '/_r234_r17/m/stores_v3.tsv') as f:
    r = csv.DictReader(f, delimiter='\t')
    for row in r:
        stores[int(row['vt'], 16)].append(row)

mism, same = [], []
for k, c in CL.items():
    v = I(c.get('vtable_va'))
    cv = c.get('col_va')
    if not v or not cv:
        continue
    (mism if D(v - 4) != I(cv) else same).append((v, I(cv), k, c))
print('mismatch=%d same=%d' % (len(mism), len(same)))

rows = []
for v, cvv, k, c in sorted(mism):
    a = col(D(v - 4))       # COL from vt-4
    b = col(cvv)            # symbol col_va
    st = stores.get(v, [])
    store_disp = sorted({int(s['disp']) for s in st if s['disp'] not in ('', 'None')})
    rows.append((v, k, a, b, store_disp, len(st)))

# --- distributions ---
d_mism = collections.Counter(r[2]['mdisp'] if r[2] else None for r in rows)
d_sym = collections.Counter(r[3]['mdisp'] if r[3] else None for r in rows)
print('\nmdisp of COL at dword(vt-4):', dict(d_mism))
print('mdisp of COL at col_va     :', dict(d_sym))
same_td = sum(1 for r in rows if r[2] and r[3] and r[2]['td'] == r[3]['td'])
same_chd = sum(1 for r in rows if r[2] and r[3] and r[2]['chd'] == r[3]['chd'])
print('both COLs share td : %d / %d' % (same_td, len(rows)))
print('both COLs share chd: %d / %d' % (same_chd, len(rows)))
eq_mdisp = sum(1 for r in rows if r[2] and r[3] and r[2]['mdisp'] == r[3]['mdisp'])
print('both COLs have equal mdisp: %d / %d' % (eq_mdisp, len(rows)))
eq_pcd = sum(1 for r in rows if r[2] and r[3] and r[2]['pcd'] == r[3]['pcd'])
print('both COLs have equal pcd   : %d / %d' % (eq_pcd, len(rows)))

# --- does the store disp agree with the vt-4 COL mdisp or the symbol COL mdisp? ---
agree_vtm4 = agree_sym = agree_none = 0
detail_mix = []
for v, k, a, b, sd, ns in rows:
    if not a or not b or not sd:
        agree_none += 1
        continue
    if a['mdisp'] in sd and b['mdisp'] not in sd:
        agree_vtm4 += 1
    elif b['mdisp'] in sd and a['mdisp'] not in sd:
        agree_sym += 1
    else:
        detail_mix.append((v, k, a['mdisp'], b['mdisp'], sd, ns))
print('\nstore disp agrees with COL(vt-4).mdisp only : %d' % agree_vtm4)
print('store disp agrees with col_va.mdisp only    : %d' % agree_sym)
print('ambiguous / no store                        : %d' % agree_none)
print('mixed cases:')
for x in detail_mix:
    print('   vt=%08x %-32s mdisp(vt-4)=%-8s mdisp(col_va)=%-8s storedisp=%s n=%d' % (x[0], x[1], x[2], x[3], x[4], x[5]))

print('\n--- full table (vt cls mdisp_vt4 mdisp_colva pcd_vt4 pcd_colva td_equal chd_equal store_disp) ---')
for v, k, a, b, sd, ns in rows:
    print('%08x %-32s %-8s %-8s %-8s %-8s %s %s %s n=%d' % (
        v, k, a and a['mdisp'], b and b['mdisp'], a and a['pcd'], b and b['pcd'],
        a and b and a['td'] == b['td'], a and b and a['chd'] == b['chd'], sd, ns))

# --- control: the 866 'same' ones -- is their store disp == mdisp? ---
cc = collections.Counter()
for v, cvv, k, c in sorted(same):
    a = col(D(v - 4))
    st = stores.get(v, [])
    sd = {int(s['disp']) for s in st if s['disp'] not in ('', 'None')}
    if not a:
        cc['no COL at vt-4'] += 1
    elif not sd:
        cc['no store'] += 1
    elif a['mdisp'] in sd:
        cc['store disp == mdisp'] += 1
    else:
        cc['store disp != mdisp'] += 1
print('\ncontrol (866 same ones):', dict(cc))

# --- the 3 that fail to parse ---
bad = []
for k, c in CL.items():
    v = I(c.get('vtable_va'))
    cv = c.get('col_va')
    if not v or not cv:
        bad.append(('no col_va' if not cv else 'no vtable_va', k, c))
        continue
    if col(D(v - 4)) is None and col(I(cv)) is None:
        bad.append(('neither parses', k, c))
print('\nclasses where neither COL parses / field missing: %d' % len(bad))
for x in bad[:12]:
    print('  ', x[0], x[1])

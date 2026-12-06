"""R236 m1: the 88 symbol vtables whose dword(vt-4) != col_va -- what are they?

Question: is dword(vt-4) a valid COL (RTTI complete object locator) and does it
belong to another registered class, or is vt-4 simply not a COL slot at all
(so the field is meaningless and col_va is the right answer)?
"""
import sys, json, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
D = lib.dword
BASE = lib.BASE

d = json.load(open(BASE + '/out/reverse/symbols.json'))
CL = d['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x

def col_ok(p):
    """COL layout: [sig=0][mdisp][pcdOffset][pTypeDescriptor][pClassHierarchy]"""
    if not p or not lib.in_image(p, 0x18):
        return None
    sig = D(p)
    mdisp = D(p + 4)
    pcd = D(p + 8)
    td = D(p + 0xc)
    chd = D(p + 0x10)
    if sig != 0 or td is None or lib.sec_of(td) not in ('.rdata', '.data'):
        return None
    nm = lib.cstr(td + 8, 128)
    if nm is None or not nm.startswith(b'.?A'):
        return None
    return dict(sig=sig, mdisp=mdisp, pcd=pcd, td=td, chd=chd, name=nm.decode('latin1'))

# index: col_va -> class key  (from symbols.json)
COL2CLS = collections.defaultdict(list)
for k, c in CL.items():
    cv = c.get('col_va')
    if cv:
        COL2CLS[I(cv)].append(k)

mism = []
for k, c in CL.items():
    v = I(c.get('vtable_va'))
    cv = c.get('col_va')
    if not v or not cv:
        continue
    cvv = I(cv)
    if D(v - 4) != cvv:
        mism.append((v, cvv, D(v - 4), k, c))

print('symbol classes with vtable_va and col_va: %d' % len([1 for c in CL.values() if c.get('vtable_va') and c.get('col_va')]))
print('mismatch count: %d' % len(mism))

# classify dword(vt-4)
cat = collections.Counter()
rows = []
for v, cvv, dm, k, c in sorted(mism):
    ok = col_ok(dm)
    own = col_ok(cvv)
    owners = []
    if ok is None:
        cat['A dword(vt-4) is not a readable COL'] += 1
        kind = 'A'
    else:
        owners = COL2CLS.get(dm, [])
        if owners:
            cat['B dword(vt-4) is another registered class COL'] += 1
            kind = 'B'
        else:
            cat['C dword(vt-4) is a valid COL, no class registers it'] += 1
            kind = 'C'
    rows.append((kind, v, cvv, dm, k, ok['name'] if ok else '', own['name'] if own else '', owners))

print()
for kk, n in sorted(cat.items()):
    print('  %-58s %d' % (kk, n))
print()
print('--- detail (kind vt col_va dword(vt-4) class  colname_from_vt-4  colname_from_col_va  owners) ---')
for r in rows:
    print('%s %08x %08x %08x %-34s %-30s %-30s %s' % (r[0], r[1], r[2], r[3] or 0, r[4], r[5], r[6], ','.join(r[7])[:60]))

# is vt actually at a "vt-4 == COL" slot anywhere (i.e. is vt-4 a real slot)?
# control: for all 954, how many have dword(vt-4) valid COL at all
allok = 0
tot = 0
for k, c in CL.items():
    v = I(c.get('vtable_va'))
    if not v:
        continue
    tot += 1
    if col_ok(D(v - 4)):
        allok += 1
print()
print('control: of %d symbol vtables, dword(vt-4) parses as COL: %d (%.1f%%)' % (tot, allok, 100.0 * allok / tot))
# control: is col_va itself valid COL?
cvok = sum(1 for k, c in CL.items() if c.get('col_va') and col_ok(I(c['col_va'])))
cvtot = sum(1 for k, c in CL.items() if c.get('col_va'))
print('control: of %d col_va fields, parses as COL: %d (%.1f%%)' % (cvtot, cvok, 100.0 * cvok / cvtot))

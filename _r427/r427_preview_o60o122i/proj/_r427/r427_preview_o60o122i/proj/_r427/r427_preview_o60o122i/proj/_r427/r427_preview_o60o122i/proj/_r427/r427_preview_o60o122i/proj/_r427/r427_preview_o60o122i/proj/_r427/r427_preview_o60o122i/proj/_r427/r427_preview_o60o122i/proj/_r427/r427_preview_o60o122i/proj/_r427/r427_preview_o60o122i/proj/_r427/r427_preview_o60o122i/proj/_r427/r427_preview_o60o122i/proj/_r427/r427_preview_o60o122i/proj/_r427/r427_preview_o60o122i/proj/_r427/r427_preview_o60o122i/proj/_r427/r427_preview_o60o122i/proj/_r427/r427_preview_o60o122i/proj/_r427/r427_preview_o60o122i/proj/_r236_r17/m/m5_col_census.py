"""R236 m5: full-image COL census -- how many CompleteObjectLocators exist, grouped by
TypeDescriptor; how many vtables per class; and how big the 'symbols.json keeps only one
COL per class' undercount is.

Predicate for COL (same as R235/R236 m1):
  dword(COL) == 0, dword(COL+0xc) -> .rdata/.data and bytes(td+8) start with '?A' name,
  dword(COL+0x10) -> a CHD whose dword(+8) = numBaseClasses in 1..64, dword(+0x0c) -> BCA.

vtable predicate: dword(vt-4) == COL and dword(vt) is a .text pointer; runlen = maximal
prefix of .text pointers.

Controls
  X1 every symbols.json vtable_va must be found by the sweep
  X2 every symbols.json col_va must be a COL found by the sweep
  X3 changing td+8 offset (name at +8 vs +0) must collapse the COL count
"""
import sys, json, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
D = lib.dword
BASE = lib.BASE
TEXT_P = lambda v: bool(v) and lib.sec_of(v) == '.text'

d = json.load(open(BASE + '/out/reverse/symbols.json'))
CL = d['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x

SEC = {}
for n, sva, vs, raw, rs, base in lib.SECS:
    SEC[n] = (base, base + max(vs, rs))

def scan_range(lo, hi, step=4):
    for p in range(lo + 0x18, hi - 0x18, step):
        yield p

def col_at(p, nameoff=8):
    if D(p) != 0:
        return None
    td = D(p + 0xc)
    if not td or lib.sec_of(td) not in ('.rdata', '.data'):
        return None
    nm = lib.cstr(td + nameoff, 200)
    if not nm or not nm.startswith(b'.?A'):
        return None
    chd = D(p + 0x10)
    if not chd or lib.sec_of(chd) not in ('.rdata', '.data'):
        return None
    num = D(chd + 8)
    bca = D(chd + 0x0c)
    if not num or not (1 <= num <= 64):
        return None
    if not bca or lib.sec_of(bca) not in ('.rdata', '.data'):
        return None
    return dict(p=p, mdisp=D(p + 4), pcd=D(p + 8), td=td, chd=chd, num=num,
                name=nm.decode('latin1'))

COLS = {}
for n in ('.rdata', '.data'):
    lo, hi = SEC[n]
    for p in scan_range(lo, hi):
        c = col_at(p)
        if c:
            COLS[p] = c
print('distinct COL records found in image: %d' % len(COLS))
print('  with mdisp 0 : %d' % sum(1 for c in COLS.values() if c['mdisp'] == 0))
print('  mdisp dist (top 12):', collections.Counter(c['mdisp'] for c in COLS.values()).most_common(12))

BYTD = collections.defaultdict(list)
for p, c in COLS.items():
    BYTD[c['td']].append(p)
print()
print('distinct TypeDescriptors referenced by a COL: %d' % len(BYTD))
print('COLs-per-TD distribution:', dict(sorted(collections.Counter(len(v) for v in BYTD.values()).items())))
print('TDs with >1 COL: %d' % sum(1 for v in BYTD.values() if len(v) > 1))

# ---- vtable sweep ----
VTS = {}
for n in ('.rdata', '.data'):
    lo, hi = SEC[n]
    for v in range(lo + 4, hi - 4, 4):
        c = D(v - 4)
        if c in COLS and TEXT_P(D(v)):
            VTS.setdefault(c, []).append(v)
print()
print('COL records that own >=1 vtable slot: %d' % len(VTS))
multi = {c: v for c, v in VTS.items() if len(v) > 1}
print('COL records owning >1 candidate vtable slot: %d (control on the sweep)' % len(multi))

allvt = sorted(v for vs in VTS.values() for v in vs)
print('candidate vtable starts total: %d' % len(allvt))

def runlen(v):
    n = 0
    while TEXT_P(D(v + 4 * n)):
        n += 1
    return n

# ---- symbols.json coverage ----
symv = set()
symc = set()
for k, c in CL.items():
    v = I(c.get('vtable_va'))
    if v:
        symv.add(v)
    cv = c.get('col_va')
    if cv:
        symc.add(I(cv))
miss_v = sorted(v for v in symv if not (D(v - 4) in COLS and TEXT_P(D(v))))
miss_c = sorted(c for c in symc if c not in COLS)
print()
print('X1 symbols.json vtable_va not reproduced by sweep: %d %s' % (len(miss_v), [hex(x) for x in miss_v[:6]]))
print('X2 symbols.json col_va not reproduced as COL   : %d %s' % (len(miss_c), [hex(x) for x in miss_c[:6]]))

# ---- how many classes really have >1 vtable ----
print()
print('== classes whose TD has more than one COL, and how many of those TDs actually own '
      'more than one vtable slot ==')
td_with_vts = collections.defaultdict(set)
for c, vs in VTS.items():
    td_with_vts[COLS[c]['td']].update(vs)
nmulti_td = sum(1 for td, s in td_with_vts.items() if len(s) > 1)
print('TDs with >=1 vtable slot: %d ; TDs with >=2 distinct vtable slots: %d' % (len(td_with_vts), nmulti_td))
print('TDs with >=1 vtable slot but only one: %d' % sum(1 for s in td_with_vts.values() if len(s) == 1))
print('TDs with >=2 vtables: sample ->')
shown = 0
for td, s in sorted(td_with_vts.items()):
    if len(s) < 2:
        continue
    nm = lib.cstr(td + 8, 200)
    reg = [k for k, c in CL.items() if I(c.get('vtable_va')) in s]
    print('   td=%08x %-38s vtables=%s registered=%s'
          % (td, (nm or b'?').decode('latin1'), [hex(x) for x in sorted(s)], reg))
    shown += 1
    if shown >= 14:
        break

# ---- X3 control: wrong name offset ----
bad = 0
for n in ('.rdata', '.data'):
    lo, hi = SEC[n]
    for p in scan_range(lo, hi):
        if col_at(p, nameoff=0):
            bad += 1
print()
print('X3 control: COL records with the name read at td+0 = %d (must be ~0)' % bad)

# ---- the 88: which other COL of the same td do they use? ----
mism = []
for k, c in CL.items():
    v = I(c.get('vtable_va'))
    cv = c.get('col_va')
    if not v or not cv:
        continue
    if D(v - 4) != I(cv):
        mism.append((v, I(cv), D(v - 4), k))
print()
print('88-check: mismatches = %d' % len(mism))
same_td = 0
rank = collections.Counter()
for v, cv, dm, k in mism:
    a, b = COLS.get(dm), COLS.get(cv)
    if not a or not b:
        continue
    if a['td'] == b['td']:
        same_td += 1
        order = sorted(BYTD[a['td']])
        rank[order.index(dm)] += 1
print('  of those, both COLs share the same TD : %d' % same_td)
print('  rank of dword(vt-4) inside its TD COL list:', dict(rank))

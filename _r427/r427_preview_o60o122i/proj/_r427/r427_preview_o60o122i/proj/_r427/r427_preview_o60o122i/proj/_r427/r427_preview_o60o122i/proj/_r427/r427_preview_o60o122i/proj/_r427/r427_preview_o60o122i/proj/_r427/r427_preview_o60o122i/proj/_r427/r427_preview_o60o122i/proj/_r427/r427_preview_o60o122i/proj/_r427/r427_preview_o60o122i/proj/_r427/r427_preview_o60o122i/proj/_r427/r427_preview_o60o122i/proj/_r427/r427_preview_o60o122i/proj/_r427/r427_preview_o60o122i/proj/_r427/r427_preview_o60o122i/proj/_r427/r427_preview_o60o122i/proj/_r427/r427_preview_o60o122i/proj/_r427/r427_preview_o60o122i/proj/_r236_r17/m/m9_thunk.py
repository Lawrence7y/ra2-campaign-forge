"""R236 m9: FIVE assertable facts, plus the byte-level test that secondary (mdisp != 0)
vftables are THUNK arrays.

F1 col_va (symbols.json) == the lowest-addressed COL record of its TypeDescriptor,
   for all 954 classes -- i.e. it is NOT 'the COL of the registered vtable'.
F2 88 == (TDs with >1 COL) - (TDs whose registered vtable's own COL is that lowest one).
F3 dword(vt-4) always equals the registered vtable's own COL, and its mdisp equals the
   displacement actually used by every literal store of that vtable (R236 m2/m3).
F4 1214 COL records are pairwise disjoint (>= 0x18 apart) => the census is not over-counting.
F5 secondary vftables with mdisp != 0 have slot 0 = a this-adjustor thunk
   (add/sub ecx, imm  then jmp), while mdisp == 0 vftables do not.

Controls
  G1 thunk scan on mdisp==0 vtables must come out near zero (positive/negative discrimination)
  G2 the thunk immediate must equal the COL's own mdisp, not some other COL's
  G3 a wrong test (looking for 'add esp') must find ~nothing
"""
import sys, json, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
D, U8, U16 = lib.dword, lib.u8, lib.u16
BASE = lib.BASE
TEXT_P = lambda v: bool(v) and lib.sec_of(v) == '.text'
d = json.load(open(BASE + '/out/reverse/symbols.json'))
CL = d['classes']
I = lambda x: int(x, 16) if isinstance(x, str) else x
SEC = {n: (b, b + max(vs, rs)) for n, sva, vs, raw, rs, b in lib.SECS}

def col_at(p):
    if D(p) != 0:
        return None
    td = D(p + 0xc)
    if not td or lib.sec_of(td) not in ('.rdata', '.data'):
        return None
    nm = lib.cstr(td + 8, 200)
    if not nm or not nm.startswith(b'.?A'):
        return None
    chd = D(p + 0x10)
    if not chd or lib.sec_of(chd) not in ('.rdata', '.data'):
        return None
    num = D(chd + 8)
    if not num or not (1 <= num <= 64) or not D(chd + 0x0c):
        return None
    return dict(p=p, mdisp=D(p + 4), td=td, chd=chd, num=num, name=nm.decode('latin1'))

COLS = {}
for n in ('.rdata', '.data'):
    lo, hi = SEC[n]
    for p in range(lo + 0x18, hi - 0x18, 4):
        c = col_at(p)
        if c:
            COLS[p] = c
BYTD = collections.defaultdict(list)
for p, c in COLS.items():
    BYTD[c['td']].append(p)
for v in BYTD.values():
    v.sort()
VT_OF = {}
for n in ('.rdata', '.data'):
    lo, hi = SEC[n]
    for v in range(lo + 4, hi - 4, 4):
        c = D(v - 4)
        if c in COLS and TEXT_P(D(v)):
            VT_OF[c] = v
def runlen(v):
    n = 0
    while TEXT_P(D(v + 4 * n)):
        n += 1
    return n

res = []
def chk(t, c, det=''):
    res.append((t, bool(c), det))

# ---------- F1 ----------
f1 = 0
tot = 0
for k, c in CL.items():
    v, cv = I(c.get('vtable_va')), c.get('col_va')
    if not v or not cv:
        continue
    tot += 1
    cvv = I(cv)
    td = COLS[cvv]['td'] if cvv in COLS else None
    if td is None:
        continue
    if cvv == BYTD[td][0]:
        f1 += 1
print('F1 col_va is the lowest-addressed COL of its TD: %d / %d' % (f1, tot))
chk('F1 symbols.json col_va is always the lowest-addressed COL of its TypeDescriptor',
    f1 == tot, 'n=%d/%d' % (f1, tot))

# ---------- F2 ----------
multi = [td for td, lst in BYTD.items() if len(lst) > 1]
mism = []
for k, c in CL.items():
    v, cv = I(c.get('vtable_va')), c.get('col_va')
    if v and cv and D(v - 4) != I(cv):
        mism.append((v, I(cv), D(v - 4), k))
reg_is_low = 0
for k, c in CL.items():
    v = I(c.get('vtable_va'))
    if not v or D(v - 4) not in COLS:
        continue
    td = COLS[D(v - 4)]['td']
    if BYTD[td] and D(v - 4) == BYTD[td][0]:
        reg_is_low += 1
print('F2 TDs with >1 COL = %d ; registered vit at the lowest COL = %d ; difference = %d ; observed mismatches = %d'
      % (len(multi), reg_is_low, len(multi) - reg_is_low, len(mism)))
chk('F2 the 88 mismatches are exactly (multi-COL TDs) minus (registered vit at the lowest COL)',
    len(mism) == len(multi) - reg_is_low, 'mism=%d multi=%d low=%d' % (len(mism), len(multi), reg_is_low))
chk('F2b every mismatch has both COLs under the same TD', all(
    COLS.get(m[2], {}).get('td') == COLS.get(m[1], {}).get('td') for m in mism), '')

# ---------- F3 ----------
store = collections.defaultdict(list)
with open(BASE + '/_r234_r17/m/stores_v3.tsv') as f:
    f.readline()
    for line in f:
        a = line.rstrip('\n').split('\t')
        if a[3] == '':
            continue
        store[int(a[1], 16)].append(int(a[3]))
f3 = 0
f3n = 0
bad = []
for v, lst in store.items():
    c = COLS.get(D(v - 4))
    if c is None:
        continue
    f3n += 1
    if all(x == c['mdisp'] for x in lst):
        f3 += 1
    else:
        bad.append((v, c['mdisp'], sorted(set(lst))))
print('F3 displaced stores whose disp == mdisp(COL(vt-4)) for ALL its sites: %d / %d' % (f3, f3n))
print('   counter-examples:', [('%08x' % x[0], x[1], x[2]) for x in bad[:8]])
chk('F3 for every vtable, all its displaced literal stores use exactly its own COL mdisp',
    len(bad) == 0, 'n=%d/%d' % (f3, f3n))

# ---------- F4 ----------
P = sorted(COLS)
ovl = [(a, b) for a, b in zip(P, P[1:]) if b < a + 0x18]
print('F4 overlapping COL pairs: %d ; min gap = 0x%x' % (len(ovl), min(b - a for a, b in zip(P, P[1:]))))
chk('F4 the 1214 COL records are pairwise disjoint', len(ovl) == 0, 'n=%d' % len(ovl))

# ---------- F5 / G1 / G2 / G3 ----------
def thunk_of(fa):
    """decode at most 3 instructions; report (kind, imm) if it is a this-adjustor thunk."""
    a = fa
    imm = None
    for _ in range(3):
        i = lib.insn_at(a)
        if i is None:
            return (None, None)
        _, sz, mn, op = i
        if mn in ('add', 'sub') and ', 0x' in op and op.split(',')[0].strip() in ('ecx', 'cx'):
            imm = int(op.split(',')[1].strip(), 16) * (-1 if mn == 'sub' else 1)
            a += sz
            continue
        if mn == 'jmp':
            return ('thunk', imm)
        return ('other:%s' % mn, imm)
    return ('other:too-long', imm)

scnd = [c for c in COLS.values() if c['mdisp'] != 0 and c['p'] in VT_OF]
prim = [c for c in COLS.values() if c['mdisp'] == 0 and c['p'] in VT_OF]
print()
print('F5 secondary vtables (mdisp != 0) = %d ; primary (mdisp == 0) = %d' % (len(scnd), len(prim)))
st = collections.Counter()
good = 0
for c in scnd:
    vt = VT_OF[c['p']]
    f0 = D(vt)
    kind, imm = thunk_of(f0)
    st[(c['mdisp'], kind, imm == c['mdisp'] if imm is not None else None)] += 1
    if kind == 'thunk' and imm == c['mdisp']:
        good += 1
print('F5 slot0 of secondary vtables is a thunk whose immediate == its own mdisp: %d / %d' % (good, len(scnd)))
print('   breakdown (mdisp, kind, imm_matches) ->', dict(sorted(st.items(), key=lambda x: str(x[0]))))
chk('F5 slot 0 of a secondary vtable is a this-adjustor thunk adding exactly its own COL mdisp',
    good == len(scnd), 'n=%d/%d' % (good, len(scnd)))

pt = 0
pk = collections.Counter()
for c in prim:
    vt = VT_OF[c['p']]
    kind, imm = thunk_of(D(vt))
    pk[kind] += 1
    if kind == 'thunk' and imm == 0:
        pt += 1
print('G1 control: primary (mdisp==0) vtable slot0 is a thunk: %d / %d ; kinds=%s'
      % (pt, len(prim), dict(pk.most_common(6))))
chk('G1 primary vtables do NOT look like this-adjustor thunks', pt <= len(prim) * 0.05, 'n=%d/%d' % (pt, len(prim)))

# G2: the immediate equals its own mdisp but NOT another COL's mdisp
g2 = 0
for c in scnd:
    vt = VT_OF[c['p']]
    kind, imm = thunk_of(D(vt))
    if imm is None:
        continue
    others = set()
    for o in COLS.values():
        if o['td'] == c['td'] and o['p'] != c['p']:
            others.add(o['mdisp'])
    if imm == c['mdisp'] and imm not in others:
        g2 += 1
print('G2 control: immediate is unique to its own COL inside the TD: %d / %d' % (g2, len(scnd)))
chk('G2 the thunk immediate is its own COL mdisp and differs from the sibling COLs', g2 == len(scnd), 'n=%d/%d' % (g2, len(scnd)))

# G3: wrong pattern
g3 = 0
for c in scnd:
    vt = VT_OF[c['p']]
    b = lib.bytes_at(D(vt), 4)
    if b[:2] in (b'\x81\xc4', b'\x83\xc4'):     # add esp, imm
        g3 += 1
print('G3 control: secondary vtable slot0 is "add esp,imm": %d (must be 0)' % g3)
chk('G3 the wrong this-adjustor register (esp) never appears', g3 == 0, 'n=%d' % g3)

print()
nf = 0
for t, ok, det in res:
    print(('PASS  ' if ok else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if ok else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))

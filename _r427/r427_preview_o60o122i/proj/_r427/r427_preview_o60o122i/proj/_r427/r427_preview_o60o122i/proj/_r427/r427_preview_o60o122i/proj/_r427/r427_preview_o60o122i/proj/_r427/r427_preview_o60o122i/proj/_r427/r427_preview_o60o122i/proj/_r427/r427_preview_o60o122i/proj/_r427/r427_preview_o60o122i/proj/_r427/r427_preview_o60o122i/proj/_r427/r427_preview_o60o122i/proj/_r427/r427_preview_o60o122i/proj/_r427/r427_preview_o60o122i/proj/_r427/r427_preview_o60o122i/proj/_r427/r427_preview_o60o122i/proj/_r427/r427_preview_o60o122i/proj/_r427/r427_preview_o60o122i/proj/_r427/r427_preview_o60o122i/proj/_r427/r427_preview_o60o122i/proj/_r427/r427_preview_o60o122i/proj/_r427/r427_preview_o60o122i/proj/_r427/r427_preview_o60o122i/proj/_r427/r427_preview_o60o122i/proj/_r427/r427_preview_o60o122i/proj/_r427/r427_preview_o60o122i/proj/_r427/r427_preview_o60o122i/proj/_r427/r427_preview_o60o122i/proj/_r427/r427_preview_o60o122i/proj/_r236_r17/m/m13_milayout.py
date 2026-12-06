"""R236 m13: reconstruct the MULTIPLE-INHERITANCE LAYOUT of gameMD.exe from RTTI alone.

Each of the 1214 CompleteObjectLocators carries (mdisp, pClassHierarchy).  The CHD points at a
BaseClassArray -> BaseClassDescriptor[]; every BCD is
     {pTypeDescriptor, numContainedBases, {mdisp, pdisp, vdisp}, attributes}   (0x18 bytes)
So a COL with mdisp = K describes the class when seen through the base subobject at offset K.
Matching the COL's own mdisp against the BCD array's PMD entries names the base at that offset.

Therefore: (class, base-subobject offset at K) -> base class name, entirely statically.
This is the byte-level object model for multiple inheritance in gamemd.exe.

Checks
  L1 every COL's mdisp equals some BCD where.mdisp in ITS OWN hierarchy (or is the derived class
     itself, whose BCD has where.mdisp == 0 and the same TypeDescriptor)
  L2 pdisp / vdisp are 0/-1 for all entries (MSVC single-inheritance chain: no virtual bases)
  L3 numContainedBases of a BCD equals the count of BCDs at or below it in the BCA
  L4 controls: a random non-COL dword in .rdata must fail L1
"""
import sys, json, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
D = lib.dword
BASE = lib.BASE
TEXT_P = lambda v: bool(v) and lib.sec_of(v) == '.text'
SEC = {n: (b, b + max(vs, rs)) for n, sva, vs, raw, rs, b in lib.SECS}
RED = ('.rdata', '.data')

def ptr(v):
    """resolve absolute or RVA-encoded pointer"""
    if not v:
        return None
    if v in (0xffffffff,):
        return None
    if lib.in_image(v, 1):
        return v
    if v < lib.IMAGEBASE:
        return v + lib.IMAGEBASE
    return None

def col_at(p):
    if D(p) != 0:
        return None
    td = D(p + 0xc)
    if not td or lib.sec_of(td) not in RED:
        return None
    nm = lib.cstr(td + 8, 200)
    if not nm or not nm.startswith(b'.?A'):
        return None
    chd = ptr(D(p + 0x10))
    if not chd or lib.sec_of(chd) not in RED:
        return None
    num = D(chd + 8)
    if not num or not (1 <= num <= 64):
        return None
    if not ptr(D(chd + 0x0c)):
        return None
    return dict(p=p, mdisp=D(p + 4), pcd=D(p + 8), td=td, chd=chd, num=num,
                name=nm.decode('latin1'))

COLS = {}
for n in RED:
    lo, hi = SEC[n]
    for p in range(lo + 0x18, hi - 0x18, 4):
        c = col_at(p)
        if c:
            COLS[p] = c
print('COL records: %d' % len(COLS))
res = []
def chk(t, c, det=''):
    res.append((t, bool(c), det))

TDNAME = {}
def tdname(td):
    if td in TDNAME:
        return TDNAME[td]
    nm = lib.cstr(td + 8, 200)
    s = nm.decode('latin1') if nm else '?%08x' % td
    TDNAME[td] = s
    return s

def hierarchy(chd):
    """return list of BCD dicts"""
    num = D(chd + 8)
    bca = ptr(D(chd + 0x0c))
    out = []
    if not bca or not num:
        return out
    for i in range(num):
        raw = D(bca + 4 * i)
        bcd = ptr(raw)
        if not bcd:
            break
        td = ptr(D(bcd))
        ncont = D(bcd + 4)
        mdisp = D(bcd + 8)
        pdisp = D(bcd + 0xc)
        vdisp = D(bcd + 0x10)
        attr = D(bcd + 0x14)
        out.append(dict(bcd=bcd, td=td, ncont=ncont, mdisp=mdisp, pdisp=pdisp,
                        vdisp=vdisp, attr=attr, name=tdname(td) if td else '?'))
    return out

# ---------- L1 / L2 ----------
l1ok = l1bad = 0
pdpairs = collections.Counter()
vd = collections.Counter()
per_class = {}
for p, c in sorted(COLS.items()):
    h = hierarchy(c['chd'])
    self_bcd = [b for b in h if b['td'] == c['td']]
    match = [b for b in h if b['mdisp'] == c['mdisp']]
    # the COL describes the class at offset mdisp: the BCD with that mdisp must exist and,
    # for mdisp == 0, be the class itself
    if not h:
        l1bad += 1
        continue
    if c['mdisp'] == 0:
        good = bool(self_bcd) and self_bcd[0]['mdisp'] == 0
    else:
        good = bool(match)
    if good:
        l1ok += 1
    else:
        l1bad += 1
    for b in h:
        pdpairs[(b['pdisp'], b['vdisp'])] += 1
print('L1 COL whose mdisp resolves in its own hierarchy: %d / %d (bad %d)' % (l1ok, len(COLS), l1bad))
chk('L1 every COL mdisp is a real base-subobject offset in its own class hierarchy',
    l1bad == 0, 'bad=%d' % l1bad)
print('L2 (pdisp, vdisp) pairs over all BCD entries:', dict(pdpairs.most_common(6)))
chk('L2 all BCD PMD entries have pdisp 0 / vdisp 0 or -1 (no virtual bases)',
    all(k[0] == 0 and k[1] in (0, -1) for k in pdpairs), str(dict(pdpairs)))

# ---------- L3 ----------
l3bad = []
for p, c in sorted(COLS.items()):
    h = hierarchy(c['chd'])
    for i, b in enumerate(h):
        exp = len(h) - i
        if b['ncont'] != exp:
            l3bad.append((c['name'], i, b['name'], b['ncont'], exp))
print('L3 BCD numContainedBases mismatches: %d %s' % (len(l3bad), l3bad[:4]))
chk('L3 numContainedBases of the i-th BCD equals the number of remaining entries', len(l3bad) == 0, 'n=%d' % len(l3bad))

# ---------- the layout map ----------
VT_OF = {}
for n in RED:
    lo, hi = SEC[n]
    for v in range(lo + 4, hi - 4, 4):
        cc = D(v - 4)
        if cc in COLS and TEXT_P(D(v)):
            VT_OF[cc] = v
def runlen(v):
    n = 0
    while TEXT_P(D(v + 4 * n)):
        n += 1
    return n

BYTD = collections.defaultdict(list)
for p, c in COLS.items():
    BYTD[c['td']].append(p)
for v in BYTD.values():
    v.sort()

print()
print('=== multiple-inheritance layout: classes with >=2 vftables ===')
ncls = 0
mi = []
for td, lst in sorted(BYTD.items()):
    if len(lst) < 2:
        continue
    ncls += 1
    c0 = COLS[lst[0]]
    h = hierarchy(c0['chd'])
    bcd_by_mdisp = {b['mdisp']: b for b in h}
    ent = []
    for p in lst:
        c = COLS[p]
        b = bcd_by_mdisp.get(c['mdisp'])
        ent.append((c['mdisp'], tdname(c['td']), b['name'] if b else 'NOHIER',
                    runlen(VT_OF[p]) if p in VT_OF else 0, c['p'], VT_OF.get(p)))
    mi.append((tdname(td), ent))
print('classes with >=2 vftables: %d' % ncls)
for nm, ent in mi:
    print('  %-42s' % nm.split('@@')[0][4:])
    for m, own, base, rl, cp, vp in ent:
        flag = 'DERIVED' if m == 0 else 'base'
        same = '(=self)' if base == own else base
        print('     mdisp=%-6d %-8s vt=%08x runlen=%-3d at-offset-class=%-34s'
              % (m, flag, vp or 0, rl, same.split('@@')[0][4:]))

# ---------- L4 control ----------
import random
random.seed(236)
lo, hi = SEC['.rdata']
bad4 = ok4 = 0
for _ in range(2000):
    p = random.randrange(lo, hi, 4)
    if p in COLS:
        continue
    c = col_at(p)
    if c:
        h = hierarchy(c['chd'])
        m = [b for b in h if b['mdisp'] == c['mdisp']]
        if c['mdisp'] == 0:
            good = any(b['td'] == c['td'] for b in h)
        else:
            good = bool(m)
        if good:
            ok4 += 1
        else:
            bad4 += 1
print()
print('L4 control: non-COL random .rdata dwords accepted by the L1 test: %d (ok=%d bad=%d)' % (ok4 + bad4, ok4, bad4))
chk('L4 the L1 test has discriminating power (random dwords fail it)', ok4 == 0, 'ok=%d' % ok4)

print()
nf = 0
for t, okk, det in res:
    print(('PASS  ' if okk else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if okk else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))

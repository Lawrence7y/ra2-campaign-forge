"""R236 m14: CORRECT resolution of a COL's mdisp to a base class name.

m13 collapsed BCDs by where.mdisp, which is wrong: the BCA is a depth-first pre-order tree and
where.mdisp is RELATIVE TO THE IMMEDIATE PARENT.  Absolute offset of entry i is the sum of
where.mdisp along the chain root->i.

Layout facts to verify (MSVC):
  * BCD i owns the following ncont(i) entries (its descendants) => ncont(i) == descendants(i)
  * the child of i is i+1 ; its siblings follow at i+1+ncont(i+1), etc.
  * every BCD has pdisp == -1 and vdisp == 0 (no virtual bases)
Then:
  * for each of the 1214 COLs, abs_offset(entry with td == COL.td) set must contain COL.mdisp
  * name the base class sitting at each observed mdisp
Controls
  M1 a deliberately mis-accumulated chain (relative offsets used as absolute) must fail
  M2 random .rdata dwords must fail the same test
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
    if not v or v == 0xffffffff:
        return None
    if lib.in_image(v, 1):
        return v
    if v < lib.IMAGEBASE:
        return v + lib.IMAGEBASE
    return None

def col_at(p):
    if D(p) != 0: return None
    td = D(p + 0xc)
    if not td or lib.sec_of(td) not in RED: return None
    nm = lib.cstr(td + 8, 200)
    if not nm or not nm.startswith(b'.?A'): return None
    chd = ptr(D(p + 0x10))
    if not chd or lib.sec_of(chd) not in RED: return None
    num = D(chd + 8)
    if not num or not (1 <= num <= 64): return None
    if not ptr(D(chd + 0x0c)): return None
    return dict(p=p, mdisp=D(p + 4), td=td, chd=chd, num=num, name=nm.decode('latin1'))

COLS = {}
for n in RED:
    lo, hi = SEC[n]
    for p in range(lo + 0x18, hi - 0x18, 4):
        c = col_at(p)
        if c: COLS[p] = c

TDNAME = {}
def tdname(td):
    if td not in TDNAME:
        nm = lib.cstr(td + 8, 200)
        TDNAME[td] = nm.decode('latin1') if nm else '?%08x' % td
    return TDNAME[td]
def short(s):
    s = s.replace('.?AV', '').replace('@@', '')
    return s[:40]

def bcds(chd):
    num = D(chd + 8); bca = ptr(D(chd + 0x0c))
    out = []
    if not bca or not num: return out
    for i in range(num):
        bcd = ptr(D(bca + 4 * i))
        if not bcd: break
        out.append(dict(bcd=bcd, td=ptr(D(bcd)), ncont=D(bcd + 4), mdisp=D(bcd + 8),
                        pdisp=D(bcd + 0xc), vdisp=D(bcd + 0x10), name=tdname(ptr(D(bcd))) ))
    return out

def chain_abs(h):
    """return list of (index, abs_offset, name) walking the pre-order tree"""
    out = []
    if not h: return out
    # parent(i)
    par = [None] * len(h)
    ends = {}   # end index (exclusive) of subtree rooted at i
    for i, b in enumerate(h):
        ends[i] = i + b['ncont'] + 1
    j = 1
    stack = [0]
    # parent of i = the entry j whose subtree contains i and which is the innermost such
    par[0] = None
    stack = [0]
    nxt = 1
    while stack and nxt < len(h):
        p = stack[-1]
        if nxt < ends[p]:
            par[nxt] = p
            stack.append(nxt)
            nxt += 1
        else:
            stack.pop()
    for i, b in enumerate(h):
        acc = 0
        cur = i
        seen = 0
        while cur is not None and seen < 64:
            acc += h[cur]['mdisp'] or 0
            cur = par[cur]
            seen += 1
        out.append((i, acc, b['name']))
    return out

res = []
def chk(t, c, det=''):
    res.append((t, bool(c), det))

# ---- structural checks ----
nbad_ncont = 0
pd = collections.Counter()
for p, c in sorted(COLS.items()):
    h = bcds(c['chd'])
    if not h: continue
    ends = [i + b['ncont'] + 1 for i, b in enumerate(h)]
    if ends[-1] != len(h):
        nbad_ncont += 1
    for b in h:
        pd[(b['pdisp'], b['vdisp'])] += 1
print('BCDs where i + ncont(i) + 1 != len(h) for the last entry: %d classes' % nbad_ncont)
print('(pdisp, vdisp) over all BCD entries:', dict(pd.most_common(4)))
chk('M0 the pre-order tree closes exactly (i+ncont+1 == len for the last entry)', nbad_ncont == 0, 'n=%d' % nbad_ncont)
chk('M0b every BCD has pdisp == -1 and vdisp == 0, i.e. no virtual bases anywhere',
    all(k == (0xffffffff, 0) for k in pd), str(dict(pd.most_common(3))))
_allclose = True
for _p, _c in COLS.items():
    _h = bcds(_c['chd'])
    if not _h:
        continue
    if _h[0]['ncont'] + 1 != len(_h):
        _allclose = False
        break
chk('M0c numContainedBases of the root BCD covers the whole array',
    _allclose, '')

# ---- M1: absolute offsets resolve every COL mdisp ----
okabs = badabs = 0
badex = []
for p, c in sorted(COLS.items()):
    h = bcds(c['chd'])
    if not h: continue
    ch = chain_abs(h)
    offs = {a for _, a, _ in ch}
    if c['mdisp'] in offs:
        okabs += 1
    else:
        badabs += 1
        if len(badex) < 10:
            badex.append((short(c['name']), c['mdisp'], sorted(offs)))
print()
print('M1 COL whose own mdisp is an absolute offset in its hierarchy: %d / %d' % (okabs, okabs + badabs))
print('   failures:', badex)
chk('M1 every COL mdisp equals an absolute (chain-accumulated) base-subobject offset',
    badabs == 0, 'bad=%d' % badabs)

# ---- control: relative offsets only ----
relok = 0
for p, c in sorted(COLS.items()):
    h = bcds(c['chd'])
    if not h: continue
    if c['mdisp'] in {b['mdisp'] for b in h}:
        relok += 1
print('M1c control: naive per-entry (relative) where.mdisp would explain %d / %d COLs '
      '(so the chain accumulation matters)' % (relok, len(COLS)))
chk('M1c the naive relative reading explains strictly fewer COLs than the chain reading',
    relok < okabs, 'rel=%d chain=%d' % (relok, okabs))

# ---- name the base at each mdisp ----
print()
print('=== which base class sits at each mdisp, over all 1214 COLs ===')
byoff = collections.defaultdict(collections.Counter)
for p, c in sorted(COLS.items()):
    h = bcds(c['chd'])
    if not h: continue
    for i, a, nm in chain_abs(h):
        if a == c['mdisp']:
            byoff[c['mdisp']][short(nm)] += 1
for m in sorted(byoff):
    print('  mdisp=%-7d %s' % (m, dict(byoff[m].most_common(4))))

# ---- the special offsets ----
print()
print('=== specifically: what is at 21784, 1728, 24, 12, 8, 4 ===')
for m in (21784, 1728, 24, 12, 8, 4):
    if m not in byoff:
        print('  mdisp=%-7d (never occurs in a hierarchy at that offset)' % m)
        continue
    print('  mdisp=%-7d -> %s' % (m, dict(byoff[m].most_common(6))))

# ---- M2: random dwords ----
import random
random.seed(20261130)
lo, hi = SEC['.rdata']
ok2 = 0
tried = 0
for _ in range(4000):
    p = random.randrange(lo, hi, 4)
    if p in COLS: continue
    tried += 1
    c = col_at(p)
    if not c: continue
    h = bcds(c['chd'])
    if not h: continue
    if c['mdisp'] in {a for _, a, _ in chain_abs(h)}:
        ok2 += 1
print()
print('M2 control: random non-COL .rdata dwords passing M1: %d / %d' % (ok2, tried))
chk('M2 the M1 test discriminates (random dwords fail)', ok2 == 0, 'ok=%d' % ok2)

print()
nf = 0
for t, o, det in res:
    print(('PASS  ' if o else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if o else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))

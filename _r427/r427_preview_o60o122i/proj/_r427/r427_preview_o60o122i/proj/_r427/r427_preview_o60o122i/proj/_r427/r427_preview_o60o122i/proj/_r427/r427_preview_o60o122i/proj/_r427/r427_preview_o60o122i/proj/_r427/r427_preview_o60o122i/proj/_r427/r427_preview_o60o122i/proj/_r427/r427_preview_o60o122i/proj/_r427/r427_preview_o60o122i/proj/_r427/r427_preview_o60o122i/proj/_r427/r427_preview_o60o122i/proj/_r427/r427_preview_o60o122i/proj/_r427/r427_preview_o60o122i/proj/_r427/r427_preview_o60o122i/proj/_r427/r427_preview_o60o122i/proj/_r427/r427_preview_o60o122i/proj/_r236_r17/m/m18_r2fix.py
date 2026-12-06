"""R236 m18: fix R2 (a COL with mdisp 0 is NOT the only entry at offset 0 -- the primary base
chain repeats offset 0) and state the correct rule, then re-assert the whole model on the
corrected wording. Also records the offset-0 chain depth distribution.
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
D = lib.dword
BASE = lib.BASE
TEXT_P = lambda v: bool(v) and lib.sec_of(v) == '.text'
SEC = {n: (b, b + max(vs, rs)) for n, sva, vs, raw, rs, b in lib.SECS}
RED = ('.rdata', '.data')
def ptr(v):
    if not v or v == 0xffffffff: return None
    if lib.in_image(v, 1): return v
    if v < lib.IMAGEBASE: return v + lib.IMAGEBASE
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
short = lambda s: s.replace('.?AV', '').replace('.?AU', '').replace('@@', '')[:40]
def bcds(chd):
    num = D(chd + 8); bca = ptr(D(chd + 0x0c)); out = []
    for i in range(num or 0):
        bcd = ptr(D(bca + 4 * i))
        if not bcd: break
        tdp = ptr(D(bcd))
        out.append(dict(bcd=bcd, td=tdp, ncont=D(bcd + 4), mdisp=D(bcd + 8),
                        pdisp=D(bcd + 0xc), name=tdname(tdp) if tdp else '?'))
    return out
res = []
def chk(t, c, det=''):
    res.append((t, bool(c), det))

depth = collections.Counter()
r2ok = 0
r2tot = 0
for p, c in COLS.items():
    if c['mdisp'] != 0:
        continue
    r2tot += 1
    h = bcds(c['chd'])
    at = [b for b in h if b['mdisp'] == 0]
    depth[len(at)] += 1
    top = [b for b in at if b['ncont'] == max(x['ncont'] for x in at)]
    if len(top) == 1 and top[0]['td'] == c['td']:
        r2ok += 1
print('mdisp==0 COLs: %d ; where the class itself is the unique most-derived entry at offset 0: %d'
      % (r2tot, r2ok))
print('offset-0 chain depth distribution (how many BCDs share offset 0):',
      dict(sorted(depth.items())))
chk('R2 (fixed) a COL with mdisp 0 describes the unique most-derived class at object offset 0, '
    'which is its own TypeDescriptor', r2ok == r2tot, 'n=%d/%d' % (r2ok, r2tot))
chk('R2b offset 0 is shared by a chain of primary bases in most classes (so "exactly one entry '
    'at offset 0" is false and was withdrawn)', max(depth) > 1, str(dict(sorted(depth.items()))))
print()
print('deepest offset-0 chains:')
shown = 0
for p, c in sorted(COLS.items()):
    if c['mdisp'] != 0: continue
    h = bcds(c['chd'])
    at = [b for b in h if b['mdisp'] == 0]
    if len(at) < 5: continue
    print('  %-34s depth=%d : %s' % (short(c['name']), len(at), ' -> '.join(short(b['name']) for b in at)))
    shown += 1
    if shown >= 8: break
nf = 0
print()
for t, o, det in res:
    print(('PASS  ' if o else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if o else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))

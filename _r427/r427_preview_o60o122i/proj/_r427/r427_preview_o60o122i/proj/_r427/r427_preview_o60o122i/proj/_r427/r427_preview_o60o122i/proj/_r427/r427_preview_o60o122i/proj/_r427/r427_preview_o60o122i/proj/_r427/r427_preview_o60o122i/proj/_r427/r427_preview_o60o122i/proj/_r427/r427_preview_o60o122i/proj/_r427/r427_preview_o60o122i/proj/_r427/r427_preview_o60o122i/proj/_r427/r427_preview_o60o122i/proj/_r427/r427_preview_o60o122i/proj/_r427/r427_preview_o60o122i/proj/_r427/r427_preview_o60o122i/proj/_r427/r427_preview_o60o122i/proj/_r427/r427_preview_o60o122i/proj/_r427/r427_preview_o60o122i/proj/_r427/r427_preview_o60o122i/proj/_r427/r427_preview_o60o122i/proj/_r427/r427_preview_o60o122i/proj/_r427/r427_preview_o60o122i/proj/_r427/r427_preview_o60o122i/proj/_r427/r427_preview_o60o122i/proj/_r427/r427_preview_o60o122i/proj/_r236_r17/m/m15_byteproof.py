"""R236 m15: byte-level proof of the base-subobject identification, and the chain-vs-relative
discrepancy census (fixing m14's M1c).

Part P1: print the complete BCA/BCD bytes for TabClass (COL 0x805e48 / 0x7edfac's TD 0x816c58)
         and show that the entry with chain-absolute offset 21784 is INoticeSink.
Part P2: for every hierarchy, count entries where chain-absolute offset != the entry's own
         where.mdisp (the only entries that can discriminate the two readings).
Part P3: the 12 Locomotion classes' full layout.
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
short = lambda s: s.replace('.?AV', '').replace('.?AU', '').replace('@@', '')[:42]

def bcds(chd):
    num = D(chd + 8); bca = ptr(D(chd + 0x0c)); out = []
    if not bca or not num: return out, bca
    for i in range(num):
        bcd = ptr(D(bca + 4 * i))
        if not bcd: break
        tdp = ptr(D(bcd))
        out.append(dict(bcd=bcd, td=tdp, ncont=D(bcd + 4), mdisp=D(bcd + 8),
                        pdisp=D(bcd + 0xc), vdisp=D(bcd + 0x10), attr=D(bcd + 0x14),
                        name=tdname(tdp) if tdp else '?'))
    return out, bca

def chain(h):
    if not h: return []
    ends = [i + b['ncont'] + 1 for i, b in enumerate(h)]
    par = [None] * len(h)
    st = [0]; nxt = 1
    while st and nxt < len(h):
        p = st[-1]
        if nxt < ends[p]:
            par[nxt] = p; st.append(nxt); nxt += 1
        else:
            st.pop()
    out = []
    for i, b in enumerate(h):
        acc, cur, g = 0, i, 0
        while cur is not None and g < 64:
            acc += h[cur]['mdisp'] or 0
            cur = par[cur]; g += 1
        out.append((i, acc, b))
    return out

res = []
def chk(t, c, det=''):
    res.append((t, bool(c), det))

# ---------- P1 TabClass ----------
print('=== P1 TabClass hierarchy (TD 0x816c58) ===')
c_tab = None
for p, c in sorted(COLS.items()):
    if c['td'] == 0x816c58:
        c_tab = c
        print('COL %08x mdisp=%-6d chd=%08x num=%d' % (p, c['mdisp'], c['chd'], c['num']))
print('CHD bytes at %08x: %s' % (c_tab['chd'], lib.bytes_at(c_tab['chd'], 0x14).hex()))
h, bca = bcds(c_tab['chd'])
print('BCA at %08x ; %d BCD pointers: %s' % (bca, len(h), ['%08x' % D(bca + 4 * i) for i in range(len(h))]))
ch = chain(h)
print('%-3s %-10s %-8s %-6s %-6s %-6s %-10s %s' % ('i', 'abs_off', 'where.m', 'ncont', 'pdisp', 'vdisp', 'bcd', 'class'))
for i, a, b in ch:
    print('%-3d %-10d %-8d %-6d %-6d %-6d %-10s %s' % (i, a, b['mdisp'], b['ncont'], b['pdisp'], b['vdisp'], '%08x' % b['bcd'], short(b['name'])))
hit = [(i, a, b) for i, a, b in ch if a == 21784]
print()
print('entry at absolute offset 21784:', [(i, '%08x' % b['bcd'], short(b['name'])) for i, a, b in hit])
chk('P1 the TabClass COL mdisp 21784 is the chain-absolute offset of the INoticeSink BCD',
    len(hit) == 1 and 'INoticeSink' in hit[0][2]['name'], str([(i, short(b['name'])) for i, a, b in hit]))
# byte proof of that BCD
if hit:
    b = hit[0][2]
    print('BCD bytes at %08x: %s' % (b['bcd'], lib.bytes_at(b['bcd'], 0x18).hex()))
    print('   -> pTD=%08x (.?AVINoticeSink@@) ncont=%d where.mdisp=%d pdisp=%d vdisp=%d attr=%08x'
          % (b['td'], b['ncont'], b['mdisp'], b['pdisp'], b['vdisp'], b['attr']))
    print('COL 0x805e48 bytes: %s' % lib.bytes_at(0x805e48, 0x18).hex())
    chk('P1b the COL record at 0x805e48 is [sig=0][mdisp=21784][pcd=0][pTD=0x816c58][pCHD]',
        lib.bytes_at(0x805e48, 0x14).hex() == '00000000185500000000000' + '0' + '586c810090 5e8000'.replace(' ', ''),
        lib.bytes_at(0x805e48, 0x14).hex())

# ---------- P2 ----------
print()
print('=== P2 chain-absolute vs the entry own where.mdisp ===')
ndiff = 0
ntot = 0
ndiff_cls = set()
for p, c in COLS.items():
    h, _ = bcds(c['chd'])
    for i, a, b in chain(h):
        ntot += 1
        if a != b['mdisp']:
            ndiff += 1
            ndiff_cls.add(c['name'])
print('BCD entries: %d ; entries where chain-absolute != own where.mdisp: %d ; classes affected: %d'
      % (ntot, ndiff, len(ndiff_cls)))
print('=> m14 M1c was non-discriminating because 0 entries differ; the two readings coincide on '
      'this binary, so the absolute offset is only pinned by the COL-vs-BCD equality test, not by '
      'a chain-vs-flat contrast.' if ndiff == 0 else '')
chk('P2 the flat (relative) and chain (absolute) readings coincide everywhere, so M1c must be '
    'withdrawn rather than retuned', ndiff == 0, 'n=%d' % ndiff)

# ---------- P3 Locomotion ----------
print()
print('=== P3 the 12 Locomotion classes ===')
for p, c in sorted(COLS.items()):
    nm = short(c['name'])
    if not nm.endswith('LocomotionClass'):
        continue
    if c['mdisp'] == 0:
        continue
    h, bca = bcds(c['chd'])
    hit = [(i, a, b) for i, a, b in chain(h) if a == c['mdisp']]
    print('  %-28s COL=%08x mdisp=%-5d -> %s' % (nm, p, c['mdisp'],
          ', '.join('%s (BCD %08x ncont %d)' % (short(b['name']), b['bcd'], b['ncont']) for i, a, b in hit)))

print()
nf = 0
for t, o, det in res:
    print(('PASS  ' if o else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if o else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))

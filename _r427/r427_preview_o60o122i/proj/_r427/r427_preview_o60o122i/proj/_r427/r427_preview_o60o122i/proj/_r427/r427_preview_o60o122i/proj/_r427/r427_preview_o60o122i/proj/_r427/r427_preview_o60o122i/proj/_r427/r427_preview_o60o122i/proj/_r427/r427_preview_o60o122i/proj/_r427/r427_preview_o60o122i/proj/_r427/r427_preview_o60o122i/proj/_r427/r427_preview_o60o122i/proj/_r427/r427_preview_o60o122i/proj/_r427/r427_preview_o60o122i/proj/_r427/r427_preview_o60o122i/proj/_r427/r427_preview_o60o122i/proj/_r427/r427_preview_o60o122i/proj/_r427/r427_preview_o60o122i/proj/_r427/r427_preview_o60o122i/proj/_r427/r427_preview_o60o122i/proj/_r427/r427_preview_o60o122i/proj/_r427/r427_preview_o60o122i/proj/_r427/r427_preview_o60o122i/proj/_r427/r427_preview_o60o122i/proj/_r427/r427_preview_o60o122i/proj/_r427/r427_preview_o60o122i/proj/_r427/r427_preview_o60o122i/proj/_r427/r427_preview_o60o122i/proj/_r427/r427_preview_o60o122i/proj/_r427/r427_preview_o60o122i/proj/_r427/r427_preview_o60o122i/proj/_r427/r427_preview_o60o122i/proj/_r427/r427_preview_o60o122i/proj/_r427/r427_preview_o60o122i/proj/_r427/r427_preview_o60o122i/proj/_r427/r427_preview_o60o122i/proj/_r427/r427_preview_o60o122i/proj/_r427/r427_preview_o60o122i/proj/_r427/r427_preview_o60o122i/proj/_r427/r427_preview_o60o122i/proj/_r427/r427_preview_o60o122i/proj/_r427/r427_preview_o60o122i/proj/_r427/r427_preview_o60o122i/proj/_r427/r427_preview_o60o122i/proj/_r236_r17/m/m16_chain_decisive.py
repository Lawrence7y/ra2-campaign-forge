"""R236 m16: decisive test of the chain-absolute reading, on the 397 discriminating entries.

m15 P2 found 397 BCD entries whose chain-absolute offset differs from their own where.mdisp.
For those, the flat reading would name the WRONG class for a COL. Test:
  D1 list the classes/entries, dump one hierarchy in full
  D2 for the 137 COLs with mdisp != 0, does the chain reading name a base; does the flat
     reading name a DIFFERENT base or none? count the disagreements
  D3 the decisive cross-check: the 101 vftables whose slot0 is
     'sub dword ptr [esp+4], imm' -- the named base at chain-offset imm must equal the base
     named by the flat reading ONLY IF the two coincide; where they differ, the chain reading
     must be the one that names an interface whose BCD ncont == 0 (a leaf interface)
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
short = lambda s: s.replace('.?AV', '').replace('.?AU', '').replace('@@', '')[:36]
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
        else: st.pop()
    out = []
    for i, b in enumerate(h):
        acc, cur, g = 0, i, 0
        while cur is not None and g < 64:
            acc += h[cur]['mdisp'] or 0
            cur = par[cur]; g += 1
        out.append((i, acc, b, par[i]))
    return out

res = []
def chk(t, c, det=''):
    res.append((t, bool(c), det))

# D1
print('=== D1 one hierarchy with a non-trivial chain (abstract/AbstractClass) ===')
for p, c in sorted(COLS.items()):
    if c['td'] == 0x8177c8 and c['mdisp'] == 0:
        h, bca = bcds(c['chd'])
        ch = chain(h)
        print('AbstractClass COL=%08x chd=%08x num=%d bca=%08x' % (p, c['chd'], c['num'], bca))
        print('%-3s %-9s %-8s %-6s %-6s %s' % ('i', 'abs_off', 'where.m', 'ncont', 'parent', 'class'))
        for i, a, b, pa in ch:
            print('%-3d %-9d %-8d %-6d %-6s %s%s' % (i, a, b['mdisp'], b['ncont'], pa, short(b['name']),
                                                     '' if a == b['mdisp'] else '   <-- chain differs'))
        break

# D2
print()
print('=== D2 the 137 COLs with mdisp != 0 : chain vs flat ===')
nz = [c for c in COLS.values() if c['mdisp'] != 0]
print('COLs with mdisp != 0: %d ; distinct mdisp: %s' % (len(nz), sorted({c['mdisp'] for c in nz})))
disagree = 0
noflat = 0
rows = []
for c in sorted(nz, key=lambda x: (x['mdisp'], x['td'])):
    h, _ = bcds(c['chd'])
    ch = chain(h)
    byc = [short(b['name']) for i, a, b, pa in ch if a == c['mdisp']]
    byf = [short(b['name']) for b in h if b['mdisp'] == c['mdisp']]
    if not byf:
        noflat += 1
    if set(byc) != set(byf):
        disagree += 1
    rows.append((c['mdisp'], short(c['name']), byc, byf, len(ch)))
print('flat reading finds no entry at all for: %d / %d COLs' % (noflat, len(nz)))
print('chain and flat name a different set of bases: %d / %d' % (disagree, len(nz)))
cnt = collections.Counter((r[0], tuple(r[2]), tuple(r[3])) for r in rows)
print()
print('%-8s %-28s %-30s %-30s' % ('mdisp', 'chain names', 'flat names', 'n'))
for (m, byc, byf), n in sorted(cnt.items(), key=lambda x: (x[0][0], -x[1])):
    print('%-8d %-28s %-30s %d' % (m, ','.join(byc) or '-', ','.join(byf) or '-', n))
chk('D2 for every nonzero-mdisp COL the chain reading names exactly one base class',
    all(len(r[2]) == 1 for r in rows), 'bad=%d' % sum(1 for r in rows if len(r[2]) != 1))
chk('D2b the flat reading fails to name any base for some COLs (so chain is the correct reading)',
    noflat > 0, 'noflat=%d' % noflat)

# D3 decisive: thunk imm vs named base ncont
print()
print('=== D3 the 101 thunk vftables: base named at the chain offset ===')
VT_OF = {}
for n in RED:
    lo, hi = SEC[n]
    for v in range(lo + 4, hi - 4, 4):
        cc = D(v - 4)
        if cc in COLS and TEXT_P(D(v)): VT_OF[cc] = v
def head(vt):
    b = lib.bytes_at(D(vt), 8)
    if b[0] == 0x83 and b[1:4] == b'\x6c\x24\x04': return ('sub8', b[4])
    if b[0] == 0x81 and b[1:4] == b'\x6c\x24\x04': return ('sub32', int.from_bytes(b[4:8], 'little'))
    return ('other', None)
nleaf = 0
ntot = 0
bad = []
for c in nz:
    if c['p'] not in VT_OF: continue
    k, imm = head(VT_OF[c['p']])
    if k == 'other': continue
    ntot += 1
    h, _ = bcds(c['chd'])
    ch = chain(h)
    hit = [b for i, a, b, pa in ch if a == imm]
    if not hit:
        bad.append((short(c['name']), imm, 'no entry'))
        continue
    b = hit[0]
    if b['ncont'] == 0:
        nleaf += 1
    else:
        bad.append((short(c['name']), imm, short(b['name']), b['ncont']))
print('thunk vftables: %d ; the base named at the thunk immediate is a LEAF interface (ncont 0): %d'
      % (ntot, nleaf))
print('non-leaf / unresolved:', bad[:10])
chk('D3 the base the thunk adjusts to is always a leaf interface of the hierarchy',
    nleaf == ntot, 'n=%d/%d' % (nleaf, ntot))

print()
nf = 0
for t, o, det in res:
    print(('PASS  ' if o else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if o else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))

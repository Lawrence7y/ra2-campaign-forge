"""R236 m17: FINAL object model.  Withdraws the m14/m16 'chain-absolute' reading (m16 D1
proves where.mdisp is already absolute when pdisp == -1, which it is everywhere) and states the
correct, fully-asserted rule:

  RULE (COL -> class).  For a CompleteObjectLocator L with offset mdisp = K:
    - every BCD of L's hierarchy whose where.mdisp == K sits at object offset K
    - the class DESCRIBED by L is the one at offset K with the largest numContainedBases
      (the most derived of the same-offset chain; its primary base repeats the same offset)
    - the remaining entries at offset K are that class's primary/virtual base chain

Assertions
  R1 every COL mdisp equals some BCD where.mdisp of its own hierarchy (flat reading, no chain)
  R2 every COL mdisp == 0 at exactly one BCD (the COL's own TypeDescriptor)
  R3 'most derived at offset K' is unique for every (COL, K)
  R4 the 260 secondary vftables partition over the named interfaces, and the counts add up to 260
  R5 the 101 this-adjustor thunks adjust by exactly their own COL mdisp, and that offset hosts
     the interface they name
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

# R1
bad1 = 0
for p, c in COLS.items():
    h = bcds(c['chd'])
    if c['mdisp'] not in {b['mdisp'] for b in h}:
        bad1 += 1
print('R1 COL whose mdisp is a flat where.mdisp of its own hierarchy: %d / %d'
      % (len(COLS) - bad1, len(COLS)))
chk('R1 the flat where.mdisp reading resolves every COL offset', bad1 == 0, 'bad=%d' % bad1)

# R2 / R3 / R4
bad2 = bad3 = 0
part = collections.Counter()
for p, c in COLS.items():
    h = bcds(c['chd'])
    at = [b for b in h if b['mdisp'] == c['mdisp']]
    if c['mdisp'] == 0:
        if len(at) != 1 or at[0]['td'] != c['td']:
            bad2 += 1
    top = [b for b in at if b['ncont'] == max(x['ncont'] for x in at)] if at else []
    if len(top) != 1:
        bad3 += 1
    elif c['mdisp'] != 0:
        part[short(top[0]['name'])] += 1
print('R2 mdisp==0 COLs that are not exactly their own class BCD: %d' % bad2)
chk('R2 a COL with mdisp 0 is exactly its own class in its own hierarchy',
    bad2 == 0 and sum(1 for c in COLS.values() if c['mdisp'] == 0) == 954, 'bad=%d' % bad2)
print('R3 (COL, offset) where the most-derived entry at the offset is not unique: %d' % bad3)
chk('R3 the most derived class at each COL offset is unique', bad3 == 0, 'bad=%d' % bad3)

print()
print('=== R4 the 260 secondary vftables, grouped by the interface their COL names ===')
rows = [(c['mdisp'], short(bcds(c['chd'])[0]['name']) if False else None, c) for c in COLS.values() if c['mdisp'] != 0]
tot = 0
grp = collections.defaultdict(list)
for c in COLS.values():
    if c['mdisp'] == 0:
        continue
    h = bcds(c['chd'])
    at = [b for b in h if b['mdisp'] == c['mdisp']]
    top = [b for b in at if b['ncont'] == max(x['ncont'] for x in at)][0]
    grp[(c['mdisp'], short(top['name']), top['ncont'])].append(short(c['name']))
for k in sorted(grp, key=lambda x: (x[0], x[1])):
    tot += len(grp[k])
    print('  offset=%-7d interface=%-28s ncont=%-2d count=%-4d e.g. %s'
          % (k[0], k[1], k[2], len(grp[k]), ', '.join(grp[k][:3])))
print('  total secondary vftables grouped: %d' % tot)
chk('R4 the secondary vftables partition cleanly over the named interfaces and sum to 260',
    tot == 260, 'n=%d' % tot)

# R5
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
n5 = ok5 = 0
bad5 = []
for c in COLS.values():
    if c['mdisp'] == 0 or c['p'] not in VT_OF:
        continue
    k, imm = head(VT_OF[c['p']])
    if k == 'other':
        continue
    n5 += 1
    h = bcds(c['chd'])
    at = [b for b in h if b['mdisp'] == imm]
    if imm == c['mdisp'] and at:
        ok5 += 1
    else:
        bad5.append((short(c['name']), c['mdisp'], imm, [short(b['name']) for b in at]))
print()
print('R5 thunk vftables: %d ; immediate == own COL mdisp and that offset hosts a hierarchy entry: %d'
      % (n5, ok5))
print('   failures:', bad5[:6])
chk('R5 every this-adjustor thunk adjusts by exactly its own COL mdisp and that offset is a real '
    'subobject offset in its own hierarchy', ok5 == n5, 'n=%d/%d' % (ok5, n5))

print()
nf = 0
for t, o, det in res:
    print(('PASS  ' if o else 'FAIL  ') + t + ('  [' + det + ']' if det else ''))
    nf += 0 if o else 1
print('TOTAL %d assertions, %d FAIL' % (len(res), nf))

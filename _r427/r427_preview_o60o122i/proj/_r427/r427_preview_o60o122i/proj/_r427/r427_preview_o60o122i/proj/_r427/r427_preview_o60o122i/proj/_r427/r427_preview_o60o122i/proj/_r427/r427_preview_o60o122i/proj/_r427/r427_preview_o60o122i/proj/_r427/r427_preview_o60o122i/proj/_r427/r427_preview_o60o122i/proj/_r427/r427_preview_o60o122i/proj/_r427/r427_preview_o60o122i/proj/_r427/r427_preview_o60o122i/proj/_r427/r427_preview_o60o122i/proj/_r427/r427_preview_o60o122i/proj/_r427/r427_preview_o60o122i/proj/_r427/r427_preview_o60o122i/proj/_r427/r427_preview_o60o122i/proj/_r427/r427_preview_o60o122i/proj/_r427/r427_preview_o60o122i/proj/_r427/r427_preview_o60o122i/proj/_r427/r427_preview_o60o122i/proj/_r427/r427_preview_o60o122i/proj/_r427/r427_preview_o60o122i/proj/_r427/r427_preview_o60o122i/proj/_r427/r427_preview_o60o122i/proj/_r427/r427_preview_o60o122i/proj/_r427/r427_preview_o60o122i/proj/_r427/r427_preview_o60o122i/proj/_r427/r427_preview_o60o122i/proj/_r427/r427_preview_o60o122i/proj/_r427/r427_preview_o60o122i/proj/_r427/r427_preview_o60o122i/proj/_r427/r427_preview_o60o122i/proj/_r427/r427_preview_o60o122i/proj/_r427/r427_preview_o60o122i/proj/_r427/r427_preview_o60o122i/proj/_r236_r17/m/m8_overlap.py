"""R236 m8: CONTROL on the 1214-COL census -- are these records physically disjoint?

m7 found COLs at 0x7e1f24 / 0x7e1f2c / 0x7e1f34 / 0x7e1f50 which OVERLAP (a COL is 0x18
bytes). If the census admits overlapping records, it is over-counting and '260 unregistered
vtable slots' is not a fact about the binary.

Tests
  1 dump the raw bytes around the suspect region
  2 count how many of the 1214 COL records overlap another record
  3 the same after requiring the record to be a *vftable[-1] slot*, i.e. there exists
    vt = COL+4+r such that dword(vt-4)==COL AND dword(vt) is .text AND the record's own
    bytes do not overlap a previously accepted one -- i.e. greedy disjoint acceptance
  4 where do registered col_va live (address histogram by 0x1000 page)?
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
SEC = {n: (b, b + max(vs, rs)) for n, sva, vs, raw, rs, b in lib.SECS}

def hexdump(va, n):
    out = []
    for i in range(0, n, 16):
        a = va + i
        out.append('%08x  %s' % (a, ' '.join('%02x' % lib.u8(a + j) for j in range(16))))
        t = lib.bytes_at(a, 16)
        out.append('        %s' % ''.join(chr(c) if 32 <= c < 127 else '.' for c in t))
    return '\n'.join(out)

print('=== raw bytes 0x7e1f00..0x7e1f70 (AbstractClass vtable region) ===')
print(hexdump(0x7e1f00, 0x70))
print()
print('=== COL region for AbstractClass: 0x7fafc0..0x7fb180 ===')
print(hexdump(0x7fafc0, 0xc0))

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
P = sorted(COLS)
print()
print('1) candidate COL records: %d' % len(P))
ov = [(a, b) for a, b in zip(P, P[1:]) if b < a + 0x18]
print('2) adjacent records that OVERLAP (gap < 0x18): %d' % len(ov))
print('   sample:', [('%08x' % a, '%08x' % b) for a, b in ov[:12]])
# transitive overlap clusters
clusters = []
cur = [P[0]]
for p in P[1:]:
    if p < cur[-1] + 0x18:
        cur.append(p)
    else:
        if len(cur) > 1:
            clusters.append(cur)
        cur = [p]
if len(cur) > 1:
    clusters.append(cur)
print('3) overlap clusters: %d ; sizes: %s' % (len(clusters), collections.Counter(len(c) for c in clusters)))
for c in clusters[:6]:
    print('   cluster %08x..%08x n=%d names=%s' % (c[0], c[-1], len(c), sorted(set(COLS[x]['name'][:22] for x in c))))

# 4) greedy disjoint acceptance: prefer records that are actually referenced as vftable[-1]
refd = set()
for n in ('.rdata', '.data'):
    lo, hi = SEC[n]
    for v in range(lo + 4, hi - 4, 4):
        c = D(v - 4)
        if c in COLS and TEXT_P(D(v)):
            refd.add(c)
print()
print('4) records that really are a vftable[-1] slot: %d of %d' % (len(refd), len(COLS)))
ovr = [(a, b) for a, b in zip(sorted(refd), sorted(refd)[1:]) if b < a + 0x18]
print('   overlapping pairs among the referenced ones: %d %s' % (len(ovr), [('%08x' % a, '%08x' % b) for a, b in ovr[:10]]))

# 5) page histogram of registered col_va
hist = collections.Counter((I(c['col_va']) >> 12) << 12 for k, c in CL.items() if c.get('col_va'))
print()
print('5) registered col_va by 4KB page:')
for pg, n in sorted(hist.items()):
    print('   %08x  %d' % (pg, n))
print()
hist2 = collections.Counter((p >> 12) << 12 for p in refd)
print('   referenced COL records by page:')
for pg, n in sorted(hist2.items()):
    print('   %08x  %d' % (pg, n))

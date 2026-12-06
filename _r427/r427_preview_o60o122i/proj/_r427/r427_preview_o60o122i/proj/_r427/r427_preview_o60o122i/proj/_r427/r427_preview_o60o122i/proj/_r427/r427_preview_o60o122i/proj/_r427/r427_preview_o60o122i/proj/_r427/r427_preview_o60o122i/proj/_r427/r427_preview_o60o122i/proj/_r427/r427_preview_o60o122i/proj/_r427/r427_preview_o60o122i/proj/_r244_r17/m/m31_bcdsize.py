"""R244 m31: apply m30's overlap criterion to the BaseClassDescriptor size.
m30 proved the CompleteObjectLocator here is 5 dwords (0x14), not 6: reading +0x14 of a COL
lands on the NEXT structure. R242/R243 read BCD attributes at +0x14 and built three facts on
it (COMDAT fold key, bit3, CHD laws). If the BCD is also 5 dwords, those readings are
off-by-one-structure and must be withdrawn. Test:
  X1 BCD starts are pairwise >= S apart (S in {0x14,0x18})
  X2 a BCD's S-byte span contains no other BCD start / no BCA array start / no CHD start
  X3 what the dword at BCD+0x14 actually is
"""
import sys, collections, bisect
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

recs = collections.defaultdict(list)   # record addr -> [(class td, slot i)]
for c in COLS.values():
    for i in range(c['num']):
        r = rd32(c['bca'] + 4 * i)
        if r: recs[r].append((c['td'], i))
R0 = sorted(recs)
print('X0 distinct BCD records = %d ; total slots = %d' % (len(R0), sum(len(v) for v in recs.values())))
gaps = collections.Counter(R0[i+1] - R0[i] for i in range(len(R0)-1))
print('X0b BCD-address gap histogram (top 8):', gaps.most_common(8))
print('X0c minimum BCD gap = 0x%x' % min(gaps))
ck if False else None

for S in (0x14, 0x18):
    sp = [(r, r + S) for r in R0]
    o_bcd = sum(1 for i in range(len(sp)) for j in range(i+1, len(sp)) if sp[j][0] < sp[i][1])
    bcastarts = sorted(set(c['bca'] for c in COLS.values()))
    chdstarts = sorted(set(c['chd'] for c in COLS.values()))
    colstarts = sorted(COLS)
    def cnt(starts):
        n = 0
        for a, b in sp:
            i = bisect.bisect_left(starts, a)
            while i < len(starts) and starts[i] < b: n += 1; i += 1
        return n
    print('S=0x%x : BCD-vs-BCD overlaps=%d ; vs-BCA-start=%d ; vs-CHD-start=%d ; vs-COL-start=%d'
          % (S, o_bcd, cnt(bcastarts), cnt(chdstarts), cnt(colstarts)))

print('\nX3 what sits at BCD+0x14 for the first 12 records:')
bcastarts = set(c['bca'] for c in COLS.values())
for r in R0[:12]:
    q = rd32(r + 0x14)
    print('   %s pTD=%-40s ncont=%d mdisp=%-6d pdisp=%s +0x10=%s +0x14=%s%s'
          % (hex(r), nm(rd32(r)), rd32(r+4), dd(rd32(r+8)), hex(rd32(r+0xc) or 0),
             hex(rd32(r+0x10) or 0), hex(q or 0), '  <== next BCD' if q in recs else
             ('  <== a BCA array' if q in bcastarts else '')))

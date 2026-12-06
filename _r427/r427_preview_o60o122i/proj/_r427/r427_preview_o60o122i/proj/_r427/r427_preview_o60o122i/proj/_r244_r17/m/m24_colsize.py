"""R244 m24: how many dwords is a CompleteObjectLocator in THIS x86 build?
Decisive tests (no external docs trusted):
  Z1 gap histogram between sorted COL addresses: two adjacent COLs of size S differ by S.
  Z2 for the 205 COLs whose dword at +0x14 is nonzero, dump the 6 dwords at p and at p+0x14.
  Z3 is p+0x14 the address of any known structure (COL / vtable / CHD / BCA / TD)?
  Z4 if COL is 5 dwords: p+0x14 begins the next .rdata object. Then for the 1009 zeros,
     what is p+0x14?  (Q: is it 0 because it is a padding/zero slot?)
  Z5 control: sum(len) sanity -- the COL region is contiguous .rdata, so a 5-dword reading
     must leave no gap and no overlap with vtable-4 slots.
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

ps = sorted(COLS)
gaps = collections.Counter(ps[i+1] - ps[i] for i in range(len(ps)-1))
print('Z1 COL-address gap histogram (top 10):', gaps.most_common(10))
print('Z1b minimum gap = %d (0x%x)' % (min(gaps), min(gaps)))
ck('Z1 no two COLs closer than 0x14 -> a COL cannot be 6 dwords (0x18)', min(gaps) >= 0x14, 'min=%d' % min(gaps))

six = [p for p in ps if rd32(p + 0x14)]
print('Z2 COLs with nonzero dword at +0x14: %d' % len(six))
for p in six[:4]:
    print('   p=%s dwords: %s' % (hex(p), [hex(rd32(p + 4*i)) for i in range(6)]))
    q = rd32(p + 0x14)
    print('      then p+0x14=%s dwords: %s' % (hex(q), [hex(rd32(q + 4*i)) for i in range(5)]))
# Z3 what structures live at p+0x14
targets = set(ps)
VTADDR = set()
for v in VTS.values(): VTADDR |= set(v)
CHD = set(c['chd'] for c in COLS.values())
BCA = set(c['bca'] for c in COLS.values())
TD = set(c['td'] for c in COLS.values())
cnt = collections.Counter()
for p in six:
    q = rd32(p + 0x14)
    t = ('COL' if q in targets else 'vtable' if q in VTADDR else 'CHD' if q in CHD
         else 'BCA' if q in BCA else 'TD' if q in TD else 'other')
    cnt[t] += 1
print('Z3 what the +0x14 pointer of those COLs points at:', dict(cnt))
# Z4 for the 1009 zeros
z = [p for p in ps if not rd32(p + 0x14)]
zz = collections.Counter()
for p in z:
    q = p + 0x14
    zz['COL' if q in targets else 'vtable' if q in VTADDR else 'CHD' if q in CHD
       else 'BCA' if q in BCA else 'TD' if q in TD else 'other'] += 1
print('Z4 for the zero cases, what starts exactly at p+0x14:', dict(zz))
# Z5: are COLs contiguous in 5-dword units?
contig = sum(1 for i in range(len(ps)-1) if ps[i+1] - ps[i] == 0x14)
print('Z5 COLs exactly 0x14 apart (5-dword packing): %d / %d pairs' % (contig, len(ps)-1))
print('Z5b 0x18 apart (6-dword packing): %d' % sum(1 for i in range(len(ps)-1) if ps[i+1] - ps[i] == 0x18))
# Z6: is the vtable-4 slot strictly 4 bytes before a COL? (yes by construction) -- instead:
#     confirm the signature dword at p is 0 and the p+4 offset matches a vtable base
sig = collections.Counter(rd32(p) for p in ps)
print('Z6 COL first-dword census:', sig.most_common(3))
ck('Z6 signature dword is 0 for every COL', set(sig) == {0}, str(set(sig)))
print('%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))

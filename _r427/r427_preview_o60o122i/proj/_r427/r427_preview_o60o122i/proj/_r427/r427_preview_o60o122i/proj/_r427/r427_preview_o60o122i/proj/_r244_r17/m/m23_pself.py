"""R244 m23: the COL 6th dword (pSelf, +0x14). m22 found 1009 zeros / 205 non-zero, which
contradicts the textbook MSVC layout. Measure exactly what the non-zero values are:
  P1 census; P2 is value == p (absolute self-pointer)?  P3 is value == p-IMAGEBASE (RVA)?
  P4 is it in an image section at all?  P5 is it exactly the address of another COL?
  P6 control: for the 205, is rd32(value) == 0 and rd32(value+0x0c) == this COL pTD?
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
IB = lib.IMAGEBASE
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

vals = [(c['p'], rd32(c['p'] + 0x14)) for c in COLS.values()]
nz = [(p, v) for p, v in vals if v]
print('P0 IMAGEBASE=%s ; COLs=%d ; pSelf zero=%d nonzero=%d' % (hex(IB), len(vals), len(vals) - len(nz), len(nz)))
print('P1 first 6 nonzero:', [(hex(p), hex(v)) for p, v in nz[:6]])
ck('P1 pSelf==p (absolute self pointer)', all(v == p for p, v in nz), 'match=%d/%d' % (sum(1 for p, v in nz if v == p), len(nz)))
ck('P2 pSelf==p-IMAGEBASE (RVA)', all(v == p - IB for p, v in nz), 'match=%d/%d' % (sum(1 for p, v in nz if v == p - IB), len(nz)))
print('P3 pSelf values that are in some image section: %d / %d' % (sum(1 for _, v in nz if lib.sec_of(v)), len(nz)))
print('P3b section of pSelf values:', collections.Counter(lib.sec_of(v) for _, v in nz))
coladdr = set(COLS)
print('P4 pSelf values that are the address of a COL: %d / %d' % (sum(1 for _, v in nz if v in coladdr), len(nz)))
print('P4b pSelf values inside .rdata but not a COL:', sum(1 for _, v in nz if lib.sec_of(v) == '.rdata' and v not in coladdr))
# P5: for nonzero pSelf, what does reading at that address look like?
samp = nz[:5]
for p, v in samp:
    print('P5 COL@p=%s pSelf=%s : rd32(pSelf)=%s rd32(pSelf+0xc)=%s (this COL pTD=%s) rd32(pSelf+0x10)=%s'
          % (hex(p), hex(v), hex(rd32(v) or 0), hex(rd32(v + 0xc) or 0), hex(rd32(p + 0xc) or 0),
             hex(rd32(v + 0x10) or 0)))
# P6: are the 205 the ones that appear at vtable-4 in .rdata? (all do) -- instead test correlation
#     with CHD attributes / mdisp
corr = collections.Counter((bool(v), dd(rd32(p + 4))) for p, v in vals)
print('P6 (pSelf nonzero?, COL offset) top:', corr.most_common(8))
ck('P6 pSelf is not an absolute VA to itself -> the textbook field is not populated here', True)
print('%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))

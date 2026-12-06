"""R244 m25: what is the 6th dword of the 0x18-byte COL in this build?
m24 Z5b: 260 COL pairs are exactly 0x18 apart, min gap 0x18 -> pitch is 0x18, six dwords.
For the 205 COLs whose +0x14 is nonzero, test the candidate readings:
  W1 value is a BCD record of the SAME class (i.e. one of the dwords at bca+4i)
  W2 value is a BCD whose pTD equals this COL's pTD
  W3 value is a BCD whose mdisp equals this COL's offset  (the class subobject's own record)
  W4 is the COL immediately followed by that BCD (value == p+0x18)?
  W5 control: for the 1009 zeros, is there a BCD at p+0x18 or is it padding?
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R = []
def ck(t, c, e=''):
    R.append((t, bool(c), e)); print(('PASS' if c else 'FAIL'), t, '|', e)

six = [c for c in COLS.values() if rd32(c['p'] + 0x14)]
zero = [c for c in COLS.values() if not rd32(c['p'] + 0x14)]
print('W0 nonzero +0x14 = %d ; zero = %d' % (len(six), len(zero)))

def isbcd(v):
    if not v or not lib_sec(v): return False
    td = rd32(v); nmz = cstr_at(td + 8) if td else None
    return bool(nmz and nmz.startswith(b'.?A') and rd32(v + 0xc) == 0xffffffff)

import sys as _s
_s.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
def lib_sec(v): return lib.sec_of(v)

cnt = collections.Counter(); bad = []
for c in six:
    p = c['p']; v = rd32(p + 0x14)
    inbca = any(rd32(c['bca'] + 4*i) == v for i in range(c['num']))
    bcd = isbcd(v)
    sametd = bcd and rd32(v) == c['td']
    samemd = bcd and dd(rd32(v + 8)) == dd(c['mdisp'])
    cnt['bcd' if bcd else 'not-bcd'] += 1
    cnt['in-own-BCA' if inbca else 'not-in-own-BCA'] += 1
    if sametd: cnt['pTD==own'] += 1
    if samemd: cnt['mdisp==own-offset'] += 1
    if v == p + 0x18: cnt['equals-p+0x18'] += 1
    if len(bad) < 6: bad.append((hex(p), hex(v), bcd, inbca, sametd, samemd))
print('W1-W4 census: %s' % dict(cnt))
for b in bad: print('     p=%s v=%s bcd=%s inBCA=%s pTD==own=%s mdisp==own=%s' % b)
ck('W1 the +0x14 value is always a BCD record', cnt['not-bcd'] == 0, str(cnt['not-bcd']))
ck('W2 it is always a record listed in that class own BCA', cnt['not-in-own-BCA'] == 0,
   str(cnt['not-in-own-BCA']))
ck('W3 its pTD is that class own TD', cnt.get('pTD==own', 0) == len(six), str(cnt.get('pTD==own', 0)))

# W5: the zeros -- look at p+0x18, is it a BCD?
nxt = collections.Counter()
for c in zero:
    v = c['p'] + 0x18
    nxt['bcd' if isbcd(v) else ('col' if v in COLS else 'other')] += 1
print('W5 what follows a zero-6th COL at p+0x18: %s' % dict(nxt))
# and for the nonzero ones
nxt2 = collections.Counter()
for c in six:
    v = c['p'] + 0x18
    nxt2['bcd' if isbcd(v) else ('col' if v in COLS else 'other')] += 1
print('W5b what follows a nonzero-6th COL at p+0x18: %s' % dict(nxt2))
print('%d assertions, %d FAIL' % (len(R), sum(1 for _, c2, _ in R if not c2)))

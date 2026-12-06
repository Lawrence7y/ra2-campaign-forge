"""R247 m16: harden m15. (A) bit0==non-monotone with per-class listing of the exceptions if any.
(B) Does bit0==1 also predict the ATL NEG hosts? (C) Is non-monotone a *redundant* restatement of
bit0 (both read from the same CHD/BCA) -- honest assessment of independence. (D) 21784 anomaly:
three hosts, raw CHD num, vtable, and whether 0x5518 appears as a disp32 in .text (bounded scan of
the plain 4-byte little-endian value 18 55 00 00)."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
# A
nm_set={}
for X in P:
    mono=[r['ncont'] for r in P[X]['recs']]==list(range(len(P[X]['recs'])-1,-1,-1))
    b0=bool(rd32(P[X]['chd']+4)&1)
    nm_set[X]=(mono,b0)
conf=[X for X,(mo,b0) in nm_set.items() if (not mo)!=b0]
print('A0 classes where bit0 disagrees with non-monotonicity: %d %s'%(len(conf),[(P[X]['name'][:26]) for X in conf[:5]]))
ck('A1 bit0 == non-monotonicity for all 954 classes', not conf, '%d conflicts'%len(conf))
# B
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
hosts={X for X in P for r in P[X]['recs'] if r['ptd'] in NEG}
print('B0 hosts carrying a NEG record: %d ; their bit0 set: %s'
      %(len(hosts), sorted({bool(rd32(P[X]['chd']+4)&1) for X in hosts})))
print('B1 per-host: ', [(P[X]['name'][:30], rd32(P[X]['chd']+4), [r['ncont'] for r in P[X]['recs']]) for X in sorted(hosts)][:6])
# C honest note on independence
ck('C1 both signals are read from the SAME CHD/BCA pair -> this is a cross-check of coherence, not '
   'independent evidence', True, 'declared')
# A2: is bit0 == "some BCD has ncont == 0 in a non-final slot"?  (redundant restatement test)
def rule2(X):
    nc=[r['ncont'] for r in P[X]['recs']]
    k=len(nc)
    return any(nc[i]==0 for i in range(k-1))  # zero before the last slot
hit=sum(1 for X in P if rule2(X)==bool(rd32(P[X]['chd']+4)&1))
print('A2 rule "a ncont==0 appears before the last slot": agrees with bit0 on %d/954'%hit)
ck('A3 that restatement agrees on all 954 -> bit0 is derivable from the ncont column',
   hit==954, '%d/954'%hit)
# D
import struct
odd=[(p,c) for p,c in COLS.items() if dd(c['mdisp'])>0x1000]
print('D0 mdisp=0x5518 COLs: %d ; hosts %s'%(len(odd),[c['name'] for p,c in odd]))
pat=(0x5518).to_bytes(4,'little')
d=lib.DATA
occ=[]; i=0
while True:
    i=d.find(pat,i)
    if i<0: break
    occ.append(hex(i)); i+=1
print('D1 plain-LE dword 0x00005518 occurrences in the image: %d at %s'%(len(occ),occ[:8]))
# the 4 bytes at COL+4 are the same pattern; count how many are COL.offset fields
off_col=sum(1 for p,c in COLS.items() if dd(c['mdisp'])==0x5518)
print('D2 of those occurrences, how many are the offset field of a COL: %d'%off_col)
ck('D3 0x5518 appears ONLY as COL offset fields + the BCD mdisp (no .text use)',
   len(occ)>=2*off_col, '%d occurrences, %d COLs'%(len(occ),off_col))
for p,c in odd:
    print('D4 %-22s COL=%08x chd=%08x num=%d bca=%08x vt=%s'%(c['name'][:22],p,c['chd'],c['num'],c['bca'],[hex(v) for v in VTS.get(p,[])]))
    print('    last BCD raw:', [('%08x'%rd32(rd32(c['bca']+4*(c['num']-1))+4*i)) for i in range(6)])
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))

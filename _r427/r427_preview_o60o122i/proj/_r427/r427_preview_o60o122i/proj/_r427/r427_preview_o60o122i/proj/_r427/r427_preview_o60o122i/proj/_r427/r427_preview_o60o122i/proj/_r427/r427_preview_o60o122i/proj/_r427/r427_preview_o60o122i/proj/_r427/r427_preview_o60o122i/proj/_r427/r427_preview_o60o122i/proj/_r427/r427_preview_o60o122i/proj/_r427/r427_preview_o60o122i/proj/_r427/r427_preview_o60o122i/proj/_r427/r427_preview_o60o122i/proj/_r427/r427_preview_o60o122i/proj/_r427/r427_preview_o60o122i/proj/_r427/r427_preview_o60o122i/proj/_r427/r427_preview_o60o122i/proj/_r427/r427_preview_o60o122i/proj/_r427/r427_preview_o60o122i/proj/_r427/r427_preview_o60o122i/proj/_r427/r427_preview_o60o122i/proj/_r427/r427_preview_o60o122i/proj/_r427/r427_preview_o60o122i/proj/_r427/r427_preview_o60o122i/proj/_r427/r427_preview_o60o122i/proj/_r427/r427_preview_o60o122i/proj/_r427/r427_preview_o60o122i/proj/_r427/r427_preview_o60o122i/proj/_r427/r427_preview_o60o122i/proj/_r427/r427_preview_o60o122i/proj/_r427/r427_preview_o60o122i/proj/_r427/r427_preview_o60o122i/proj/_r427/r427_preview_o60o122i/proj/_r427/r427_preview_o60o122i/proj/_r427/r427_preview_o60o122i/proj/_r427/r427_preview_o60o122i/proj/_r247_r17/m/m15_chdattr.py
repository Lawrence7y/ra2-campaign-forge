"""R247 m15: semantic decode of CHD.attributes using MSVC-documented bits, validated against two
INDEPENDENT structural signals already measured:
  bit0 (MULTINH)  <-> class is multi-inheritance, i.e. its BCA ncont column is NOT the simple
                      countdown n-1..0
  bit1 (VIRTINH)  <-> some BCD in that hierarchy has pdisp != -1 (virtual base)
  bit2 (AMBIG)    <-> ambiguous base (no independent signal here; report only)
Controls: shuffle the bit assignment; also test bit0 against an alternative "numRecords>=3" rule."""
import sys, collections, random
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
attr=collections.Counter(rd32(P[X]['chd']+4) for X in P)
print('S0 CHD.attributes histogram: %s'%dict(sorted(attr.items())))
ck('S1 only values 0/1/5 occur (bits used: 0x1 and 0x4; 0x2 never)', set(attr)=={0,1,5}, str(dict(attr)))
nonmono={X for X in P if [r['ncont'] for r in P[X]['recs']]!=list(range(len(P[X]['recs'])-1,-1,-1))}
b0={X for X in P if rd32(P[X]['chd']+4)&1}
b2={X for X in P if rd32(P[X]['chd']+4)&4}
print('S2 |non-monotone ncont| = %d ; |attr&1| = %d ; symmetric diff = %d'%(len(nonmono),len(b0),len(nonmono^b0)))
ck('S3 CHD attr bit0 (MULTINH) selects exactly the non-monotone classes', nonmono==b0,
   '%d vs %d diff %d'%(len(nonmono),len(b0),len(nonmono^b0)))
print('S4 |attr&4 (AMBIG)| = %d ; all of them also have bit0? %s'
      %(len(b2), b2<=b0))
ck('S5 ambiguity bit only occurs together with MI bit', b2<=b0, '%d/%d'%(len(b2&b0),len(b2)))
# virtual-base signal: pdisp over ALL records of ALL classes
pd=collections.Counter(dd(r['pdisp']) for X in P for r in P[X]['recs'] if r['ptd'])
print('S6 pdisp over all %d BCA records: %s'%(sum(pd.values()), dict(sorted(pd.items())[:6])))
ck('S7 every one of the 4,000+ BCA records has pdisp == -1 (no virtual bases)',
   set(pd)=={-1}, str(dict(sorted(pd.items())[:4])))
ck('S8 consistent with S1: VIRTINH bit (0x2) never set', all(not (v&2) for v in attr))
# control: does bit0 correlate with something trivial like record count?
rnd=random.Random(11)
cnt={'mono':collections.Counter(), 'nonmono':collections.Counter()}
for X in P:
    k='nonmono' if X in nonmono else 'mono'
    cnt[k][P[X]['num']]+=1
print('S9 record-count distribution mono vs nonmono:')
print('   mono    :', dict(sorted(cnt['mono'].items())[:14]))
print('   nonmono :', dict(sorted(cnt['nonmono'].items())))
# alternative rule that would be trivial: num>=12
triv={X for X in P if P[X]['num']>=12}
print('C1 alternative rule numRecords>=12 selects %d ; diff vs nonmono %d'%(len(triv),len(triv^nonmono)))
ck('C2 the MI bit is NOT explained by record count (diff > 20)', len(triv^nonmono)>20, '%d'%len(triv^nonmono))
# shuffle control
keys=sorted(P); vals=[rd32(P[X]['chd']+4)&1 for X in keys]
rnd.shuffle(vals); sh={X for X,v in zip(keys,vals) if v}
print('C3 shuffled bit0: diff vs nonmono %d'%len(sh^nonmono))
ck('C4 shuffled control breaks the correspondence', len(sh^nonmono)>20, '%d'%len(sh^nonmono))
# the 33 ambiguous: what distinguishes them? (report only)
amb=[P[X]['name'] for X in sorted(b2)[:8]]
print('S10 sample ambiguous classes:', amb)
print('S11 ambiguous classes: ncont columns %s'%[[r['ncont'] for r in P[X]['recs']] for X in list(b2)[:3]])
# ATL classes in b0?
atl=[P[X]['name'] for X in b0 if 'ATL' in P[X]['name'] or 'CComObject' in P[X]['name']]
print('S12 ATL/CComObject classes in the MI set: %d %s'%(len(atl),atl[:6]))
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))

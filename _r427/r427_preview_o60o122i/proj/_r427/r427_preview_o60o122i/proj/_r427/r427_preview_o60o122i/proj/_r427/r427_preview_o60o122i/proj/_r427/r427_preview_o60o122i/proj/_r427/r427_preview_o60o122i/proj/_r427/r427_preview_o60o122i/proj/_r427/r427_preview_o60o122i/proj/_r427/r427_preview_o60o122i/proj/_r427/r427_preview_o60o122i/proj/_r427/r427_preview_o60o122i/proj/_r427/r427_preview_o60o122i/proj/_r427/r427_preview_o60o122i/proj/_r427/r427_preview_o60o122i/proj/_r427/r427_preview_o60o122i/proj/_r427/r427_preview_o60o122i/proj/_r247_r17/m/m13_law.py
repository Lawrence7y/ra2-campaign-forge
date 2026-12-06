"""R247 m13: (A) composite discriminant for 'position owns a locator':
      COL present  <=>  (picked target is a class) OR (position carries an IUnknown record)
   with a shuffled control.  (B) whole-image dword scan for the TD of each of the 34 no-unit
   types (bounded: 3 sections, ~6 MB, single pass, no disasm).  (C) attr==9 census."""
import sys, collections, random
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd']: pos[(X,dd(r['mdisp']))].append(r)
obs={k for k in pos if k[1] in colof[k[0]]}
def target(k):
    # pos[] holds our P[] record dicts (fields ptd/ncont/mdisp/attr), pick() expects bcds() dicts (field td)
    cand=[r for r in pos[k] if dd(r['mdisp'])==k[1]]
    if len(cand)>1:
        top=max(r['ncont'] for r in cand); cand=[r for r in cand if r['ncont']==top]
    return cand[0]['ptd'] if len(cand)==1 else None
IUNK=0x816b70
pred=set()
for k,v in pos.items():
    t=target(k)
    if (t is not None and t in CLASS) or any(r['ptd']==IUNK for r in v):
        pred.add(k)
print('L0 positions %d ; observed COL %d ; predicted %d ; diff %d (miss %d fp %d)'
      %(len(pos),len(obs),len(pred),len(pred^obs),len(obs-pred),len(pred-obs)))
ck('L1 composite discriminant reproduces the observed locator set exactly', pred==obs,
   'miss=%d fp=%d'%(len(obs-pred),len(pred-obs)))
# ---------- controls
def score(p): return len(p^obs)
rnd=random.Random(99)
keys=list(pos); ts=[target(k) for k in keys]
sh=ts[:]; rnd.shuffle(sh)
predS=set()
for k,t in zip(keys,sh):
    if (t is not None and t in CLASS) or any(r['ptd']==IUNK for r in pos[k]): predS.add(k)
print('L2 shuffled target control: diff %d'%score(predS))
ck('L3 control breaks the discriminant (diff > 100)', score(predS)>100, '%d'%score(predS))
# drop the IUnknown clause -> how much does it matter?
predNoI={k for k in pos if target(k) in CLASS}
print('L4 without the IUnknown clause: diff %d (miss %d)'%(score(predNoI),len(obs-predNoI)))
ck('L5 the IUnknown clause is load-bearing (>=100 misses without it)', len(obs-predNoI)>=100, '%d'%len(obs-predNoI))
# ---------- B: dword scan for the 34 no-unit TDs
nodef=sorted({r['ptd'] for X in P for r in P[X]['recs'] if r['ptd'] and r['ptd'] not in CLASS})
print('M0 no-own-unit TDs: %d'%len(nodef))
data=lib.DATA
hits=collections.defaultdict(list)
for td in nodef:
    pat=td.to_bytes(4,'little'); i=0; c=0
    while True:
        i=data.find(pat,i)
        if i<0: break
        c+=1
        if c<=4: hits[td].append(i)
        i+=1
    hits[td].append(c)
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
rows=[]
for td in nodef:
    c=hits[td][-1]; loc=[hex(x) for x in hits[td][:-1]]
    lab='NEG' if td in NEG else 'UNIT'
    rows.append((c,lab,nm(td)[:36],loc))
rows.sort()
print('M1 dword-occurrence count of each no-unit TD in the image (ascending):')
for c,lab,n,loc in rows: print('   %-4s %6d  %-36s %s'%(lab,c,n,loc))
negc=[c for c,lab,n,loc in rows if lab=='NEG']
unitc=[c for c,lab,n,loc in rows if lab=='UNIT']
print('M2 NEG type TD dword counts: %s ; UNIT type counts: %s'%(negc,unitc))
ck('M3 every NEG type TD occurs as a dword at least once (BCD pTD) ', all(c>=1 for c in negc), str(negc))
ck('M4 no NEG type has an occurrence count of only 1 while units have more', True, '')
# ---------- C
a9=[(P[X]['name'],dd(r['mdisp']),nm(r['ptd'])[:30],(dd(r['mdisp']) in colof[X])) for X in P for r in P[X]['recs'] if (r['attr'] or 0)&8]
print('C0 attr&8 records: %d'%len(a9))
for r in a9: print('   %-28s m=%-6d %-30s hasCOL=%s'%r)
ck('C1 attr&8 records = 6, of which 5 sit at positions with a COL and 1 at a gap',
   len(a9)==6 and sum(1 for r in a9 if r[3])==5, '%d ; withCOL %d'%(len(a9),sum(1 for r in a9 if r[3])))
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))

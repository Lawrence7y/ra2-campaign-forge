"""R247 m2: raw BaseClassDescriptor field signature of the 26 uncovered (host,offset) slots owned by
the 5 forced-negative types, vs the 202 covered ones (8 OWN + IUnknown) and vs everything else.
Decisive test for item (1) of R246 'unsolved': is there a *pre-given field* that separates them?
(fields: mdisp @+8, pdisp @+0xc, ncont @+4, attr @+0x14; also record count per host, slot index)."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
LOCOF={}
for p,c in COLS.items():
    h=bcds(c)
    for v in VTS.get(p,[]):
        cand=pick(h,c['mdisp'])
        if len(cand)==1: LOCOF.setdefault((c['td'],dd(c['mdisp'])),cand[0]['td'])
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
OWN={t for t in set(LOCOF.values()) if t not in CLASS}
# every BCA record that names a no-own-unit type, grouped
def recs_of(t):
    out=[]
    for X in P:
        for r in P[X]['recs']:
            if r['ptd']==t: out.append((X,r))
    return out
grp=collections.defaultdict(list)
for t in set(list(NEG)+list(OWN)+[0x816b70]):
    for X,r in recs_of(t):
        m=dd(r['mdisp']); cov = (m in colof[X])
        lab = 'NEG' if t in NEG else 'OWN' if t in OWN else 'IUNK'
        grp[lab].append(dict(t=t,X=X,i=r['i'],m=m,ncont=r['ncont'],pdisp=dd(r['pdisp']),
                             attr=r['attr'],cov=cov,nrec=P[X]['num'],owned=(LOCOF.get((X,m))==t)))
print('=== group sizes (record instances) ===')
for k in ('NEG','OWN','IUNK'): print('  %-5s %d records ; of which offset>0: %d ; covered: %d ; owned-loc: %d'
      %(k,len(grp[k]),sum(1 for r in grp[k] if r['m']>0),sum(1 for r in grp[k] if r['cov']),
        sum(1 for r in grp[k] if r['owned'])))
def dist(lab, f, filt=lambda r: True):
    return dict(sorted(collections.Counter(f(r) for r in grp[lab] if filt(r)).items()))
print('\n=== field distributions, offset>0 records only ===')
for k in ('NEG','OWN','IUNK'):
    print('  %-5s n=%3d mdisp=%s' % (k, sum(1 for r in grp[k] if r['m']>0), dist(k,lambda r:r['m'],lambda r:r['m']>0)))
    print('        pdisp=%s' % dist(k,lambda r:r['pdisp'],lambda r:r['m']>0))
    print('        ncont=%s' % dist(k,lambda r:r['ncont'],lambda r:r['m']>0))
    print('        attr =%s' % dist(k,lambda r:r['attr'],lambda r:r['m']>0))
    print('        slotidx i=%s' % dist(k,lambda r:r['i'],lambda r:r['m']>0))
print('\n=== offset>0 records, ALL types that are not classes (universe) ===')
allun=[]
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] not in CLASS and dd(r['mdisp'])>0:
            allun.append(dict(X=X,t=r['ptd'],m=dd(r['mdisp']),ncont=r['ncont'],pdisp=dd(r['pdisp']),
                              attr=r['attr'],cov=(dd(r['mdisp']) in colof[X])))
print('  total nonzero-offset records naming a no-own-unit type: %d ; distinct (host,off): %d'
      %(len(allun), len({(r['X'],r['m']) for r in allun})))
print('  uncovered: %d records, distinct (host,off) %d, distinct types %s'
      %(sum(1 for r in allun if not r['cov']), len({(r['X'],r['m']) for r in allun if not r['cov']}),
        sorted(nm(t) for t in {r['t'] for r in allun if not r['cov']})))
print('  covered:   %d records, distinct (host,off) %d'
      %(sum(1 for r in allun if r['cov']), len({(r['X'],r['m']) for r in allun if r['cov']})))
# THE decisive comparison: pdisp over covered vs uncovered, restricted to nonzero offsets
pcov=collections.Counter(r['pdisp'] for r in allun if r['cov'])
punc=collections.Counter(r['pdisp'] for r in allun if not r['cov'])
print('\nZ1 pdisp of covered nonzero-offset records: %s'%dict(sorted(pcov.items())))
print('Z1 pdisp of uncovered nonzero-offset records: %s'%dict(sorted(punc.items())))
ck('Z2 every covered nonzero-offset record has pdisp == -1', set(pcov)=={-1}, str(dict(pcov)))
ck('Z3 every uncovered nonzero-offset record has pdisp == -1 (no virtual-base signature)',
   set(punc)=={-1}, str(dict(punc)))
ncov=collections.Counter(r['ncont'] for r in allun if r['cov'])
nunc=collections.Counter(r['ncont'] for r in allun if not r['cov'])
print('Z4 ncont covered by ncont: %s'%dict(sorted(ncov.items())))
print('Z4 ncont uncovered by ncont: %s'%dict(sorted(nunc.items())))
acov=collections.Counter(r['attr'] for r in allun if r['cov'])
aunc=collections.Counter(r['attr'] for r in allun if not r['cov'])
print('Z5 attr covered %s ; uncovered %s'%(dict(sorted(acov.items())),dict(sorted(aunc.items()))))
print('Z6 (host,off) pair collision: same pair covered AND uncovered? %d'
   %len({(r['X'],r['m']) for r in allun if r['cov']} & {(r['X'],r['m']) for r in allun if not r['cov']}))
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,c,_ in R if not c)))

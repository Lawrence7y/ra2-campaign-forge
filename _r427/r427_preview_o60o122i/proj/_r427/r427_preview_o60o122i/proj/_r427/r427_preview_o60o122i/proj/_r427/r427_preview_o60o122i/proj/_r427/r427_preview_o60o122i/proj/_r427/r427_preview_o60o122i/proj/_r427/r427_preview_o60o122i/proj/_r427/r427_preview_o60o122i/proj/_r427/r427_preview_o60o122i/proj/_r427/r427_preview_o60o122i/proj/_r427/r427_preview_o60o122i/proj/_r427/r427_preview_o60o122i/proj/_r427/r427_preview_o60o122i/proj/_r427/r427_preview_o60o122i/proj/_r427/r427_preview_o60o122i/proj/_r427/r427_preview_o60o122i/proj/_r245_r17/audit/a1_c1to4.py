"""R245-A1 audit part 1: independent recomputation of claims 1-4 + independent CHD scan."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib

def H(s): print('\n===== %s =====' % s)

colof = collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
bcaoff = {X: set(dd(r['mdisp']) for r in P[X]['recs']) for X in P}

nodef = set()
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] not in CLASS: nodef.add(r['ptd'])

H('BASE COUNTS')
print('COLS(distinct COL addrs)=%d  classes(P)=%d  VTS keys=%d  vtables=%d  one-vtable-per-COL=%s'
      % (len(COLS), len(P), len(VTS), sum(len(v) for v in VTS.values()),
         len(VTS)==sum(len(v) for v in VTS.values())))
print('distinct pTD in all BCAs=%d = CLASS %d + nodef %d (union %d)'
      % (len(CLASS|nodef), len(CLASS), len(nodef), len(CLASS)+len(nodef)))
print('total BCA records=%d' % sum(P[X]['num'] for X in P))
print('classes with 0 not in colof: %d' % sum(1 for X in P if 0 not in colof[X]))
print('max |colof|=%d  histogram(>1)=%s'
      % (max(len(v) for v in colof.values()),
         dict(sorted(collections.Counter(len(v) for v in colof.values()).items()))))

H('CLAIM 1: gap positions / records / pTD class')
sub=[X for X in P if bcaoff[X]!=colof[X]]
print('classes with bcaoff != colof: %d ; all strict subsets(=colof<bcaoff): %s ; extras sum=%d'
      % (len(sub), all(bcaoff[X]>colof[X] for X in sub),
         sum(len(colof[X]-bcaoff[X]) for X in P)))
gpos=[(X,o) for X in P for o in sorted(bcaoff[X]-colof[X])]
grec=[(X,r) for X in P for r in P[X]['recs'] if dd(r['mdisp']) not in colof[X]]
print('gap (class,offset) positions=%d ; records at gaps=%d' % (len(gpos), len(grec)))
print('gap records whose pTD in nodef: %d/%d ; whose pTD in CLASS: %d'
      % (sum(1 for X,r in grec if r['ptd'] in nodef), len(grec),
         sum(1 for X,r in grec if r['ptd'] in CLASS)))
print('gap offsets multiset=%s' % dict(sorted(collections.Counter(o for _,o in gpos).items())))
print('gaps per class=%s' % dict(sorted(collections.Counter(P[X]['name'][:34] for X,_ in gpos).items())))
# offset uniqueness inside a class
dupoff=sum(1 for X in P for o,c in collections.Counter(dd(r['mdisp']) for r in P[X]['recs']).items() if c>1)
print('(class,offset) with >1 record: %d' % dupoff)
# reverse-direction control: own-unit-typed slots never sit at a non-COL offset
own=[(X,r) for X in P for r in P[X]['recs'] if r['ptd'] in CLASS]
print('own-unit-typed slots=%d ; of them with offset NOT in colof[X]: %d'
      % (len(own), sum(1 for X,r in own if dd(r['mdisp']) not in colof[X])))
nounit=[(X,r) for X in P for r in P[X]['recs'] if r['ptd'] in nodef]
print('no-unit-typed slots=%d ; emit=%d ; noemit=%d'
      % (len(nounit), sum(1 for X,r in nounit if dd(r['mdisp']) in colof[X]),
         sum(1 for X,r in nounit if dd(r['mdisp']) not in colof[X])))

H('CLAIM 2: 5/29 split, names, slot census')
tab=collections.defaultdict(list)
for X,r in nounit: tab[r['ptd']].append((X,dd(r['mdisp']),r['i'],r['ncont'],r['attr']))
never=[t for t in tab if all(o not in colof[X] for X,o,_,_,_ in tab[t])]
always=[t for t in tab if t not in never and all(o in colof[X] for X,o,_,_,_ in tab[t])]
mixedt=[t for t in tab if t not in never and t not in always]
print('types with >=1 BCA slot: %d ; NEVER=%d ALWAYS=%d MIXED=%d ; nodef with 0 slots=%d'
      % (len(tab), len(never), len(always), len(mixedt), len(nodef)-len(tab)))
print('NEVER types (slots, distinct offsets, hosts, min offset):')
for t in sorted(never, key=nm):
    sl=tab[t]; offs=sorted(set(o for _,o,_,_,_ in sl)); hosts=sorted(set(X for X,_,_,_,_ in sl))
    print('   %-56s slots=%d offsets=%s hosts=%d (all offsets non-zero: %s)'
          % (nm(t)[:56], len(sl), offs, len(hosts), all(offs)))
print('   sum slots of NEVER = %d (gap records %d)' % (sum(len(tab[t]) for t in never), len(grec)))
print('   NEVER set == {CComObjectRootEx<CComMultiThreadModel>,CComObjectRootBase,StageClass,FlasherClass,BounceClass}: %s'
      % (sorted(nm(t) for t in never) == sorted([
         '.?AV?$CComObjectRootEx@VCComMultiThreadModel@ATL@@@ATL@@','.?AVCComObjectRootBase@@',
         '.?AVStageClass@@','.?AVFlasherClass@@','.?AVBounceClass@@'])))
z0=[t for t in always if all(o==0 for _,o,_,_,_ in tab[t])]
nz=[t for t in always if any(o!=0 for _,o,_,_,_ in tab[t])]
print('ALWAYS composition: offset0-only=%d ; has non-zero offset=%d' % (len(z0), len(nz)))
print('   non-zero-offset positives (slots, offsets, hosts):')
for t in sorted(nz, key=nm):
    sl=tab[t]
    print('     %-52s slots=%d offsets=%s hosts=%d' % (nm(t)[:52], len(sl),
          sorted(set(o for _,o,_,_,_ in sl)), len(set(X for X,_,_,_,_ in sl))))
print('   offset0-only types: %d  (offsets all 0: %s)' % (len(z0), all(all(o==0 for _,o,_,_,_ in tab[t]) for t in z0)))
print('   offset-0 no-unit slots: %d ; all emitting: %s'
      % (sum(1 for X,o,_,_,_ in nounit and [s for t in tab for s in tab[t]] if o==0),
         all(o in colof[X] for t in tab for X,o,_,_,_ in tab[t] if o==0)))

H('CLAIM 3: law L')
poly = CLASS | set(always)
pred = {X: {0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in poly) for X in P}
bad=[(P[X]['name'],sorted(pred[X]),sorted(colof[X])) for X in P if pred[X]!=colof[X]]
print('law violations=%d %s' % (len(bad), bad[:3]))
tot=sum(len(pred[X]) for X in P); obs=sum(len(colof[X]) for X in P); vt=sum(len(v) for v in VTS.values())
print('sum|pred|=%d  sum|colof|=%d  sum|VTS|=%d  len(COLS)=%d' % (tot, obs, vt, len(COLS)))
print('base breakdown: 954 offset-0 + 260 non-zero = %d ; observed non-zero=%d'
      % (954+sum(len(colof[X]-{0}) for X in P), sum(len(colof[X]-{0}) for X in P)))
extra_from_own = sum(1 for X in P for o in colof[X]-{0}
                     if any(dd(r['mdisp'])==o and r['ptd'] in CLASS for r in P[X]['recs']))
extra_from_nounit = sum(1 for X in P for o in colof[X]-{0}
                     if any(dd(r['mdisp'])==o and r['ptd'] in nodef for r in P[X]['recs']))
print('non-zero COL offsets backed by an own-unit slot=%d ; by a no-unit(positive) slot=%d'
      % (extra_from_own, extra_from_nounit))
print('  classes whose non-zero offsets come ONLY from no-unit positives: %d'
      % sum(1 for X in P if (colof[X]-{0}) and not any(dd(r['mdisp']) in colof[X]-{0} and r['ptd'] in CLASS
        for r in P[X]['recs'])))
# invariance: flipping each offset-0-only type
mut=0
for t in z0:
    p2=set(poly); p2.discard(t)
    if any(({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in p2))!=colof[X] for X in P): mut+=1
print('flipping any single offset-0-only type breaks the law for: %d of %d' % (mut, len(z0)))
mut5=0
for t in never:
    p2=set(poly)|{t}
    if any(({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in p2))!=colof[X] for X in P): mut5+=1
print('flipping any single NEVER type to positive breaks the law for: %d of %d' % (mut5, len(never)))
for t in sorted(nz, key=nm):
    p2=set(poly); p2.discard(t)
    br=sum(1 for X in P if ({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in p2))!=colof[X])
    print('  drop positive %-50s -> breaks %d classes' % (nm(t)[:50], br))

H('CLAIM 4: DOF census')
print('34 = forced_neg %d + nonzero_pos %d + offset0_only %d + no_slot %d'
      % (len(never), len(nz), len(z0), len(nodef)-len(tab)))
print('no_slot types: %s' % sorted(nm(t) for t in nodef if t not in tab))
print('offset0-only list: %s' % sorted(nm(t).replace('.?A','').replace('@@','') for t in z0))

H('INDEPENDENT CHD SCAN (.rdata/.data well-formed RTTI class-hierarchy descriptors)')
def aligned_scan(secname):
    sec=[s for s in lib.SECS if s[0]==secname][0]
    lo=sec[5]; raw=sec[3]; rs=sec[4]
    blob=lib.DATA[raw:raw+rs]
    out=[]
    n=len(blob)
    u32=int.from_bytes
    for i in range(0, n-16, 4):
        if u32(blob[i:i+4],'little')!=0: continue
        num=u32(blob[i+8:i+12],'little')
        if not (1<=num<=64): continue
        arr=u32(blob[i+12:i+16],'little')
        if not lib.in_image(arr,4): continue
        b0=lib.dword(arr)
        if not b0 or not lib.in_image(b0,4): continue
        td=lib.dword(b0)
        if not td: continue
        nmm=lib.cstr(td+8)
        if not nmm or not nmm.startswith(b'.?A'): continue
        out.append((lo+i, num, td))
    return out
chds=aligned_scan('.rdata')+aligned_scan('.data')
print('well-formed CHD-like structures found: %d ; distinct self TDs: %d'
      % (len(chds), len(set(t for _,_,t in chds))))
chd_td=set(t for _,_,t in chds)
print('that TD set == CLASS(P): %s ; CLASS-CHD=%d ; CHD-CLASS=%d'
      % (chd_td==set(P), len(set(P)-chd_td), len(chd_td-set(P))))
print('of the 34 nodef TDs, how many are basearr[0] (own) of a well-formed CHD: %d'
      % len(nodef & chd_td))
print('   =>', sorted(nm(t)[:44] for t in (nodef & chd_td))[:6])
print('CHD numBaseClasses histogram: %s' % dict(sorted(collections.Counter(n for _,n,_ in chds).items())))
# and: are the 34 TDs present as a non-first BCD entry (i.e. used as base)?
bad=0
for A,num,td in chds:
    arr=rd32(A+12)
    for k in range(num):
        b=rd32(arr+4*k)
        if not b: continue
        if k>0 and rd32(b) in nodef: bad+=1; break
print('CHDs containing a nodef type as non-first base entry (first only per CHD): %d' % bad)

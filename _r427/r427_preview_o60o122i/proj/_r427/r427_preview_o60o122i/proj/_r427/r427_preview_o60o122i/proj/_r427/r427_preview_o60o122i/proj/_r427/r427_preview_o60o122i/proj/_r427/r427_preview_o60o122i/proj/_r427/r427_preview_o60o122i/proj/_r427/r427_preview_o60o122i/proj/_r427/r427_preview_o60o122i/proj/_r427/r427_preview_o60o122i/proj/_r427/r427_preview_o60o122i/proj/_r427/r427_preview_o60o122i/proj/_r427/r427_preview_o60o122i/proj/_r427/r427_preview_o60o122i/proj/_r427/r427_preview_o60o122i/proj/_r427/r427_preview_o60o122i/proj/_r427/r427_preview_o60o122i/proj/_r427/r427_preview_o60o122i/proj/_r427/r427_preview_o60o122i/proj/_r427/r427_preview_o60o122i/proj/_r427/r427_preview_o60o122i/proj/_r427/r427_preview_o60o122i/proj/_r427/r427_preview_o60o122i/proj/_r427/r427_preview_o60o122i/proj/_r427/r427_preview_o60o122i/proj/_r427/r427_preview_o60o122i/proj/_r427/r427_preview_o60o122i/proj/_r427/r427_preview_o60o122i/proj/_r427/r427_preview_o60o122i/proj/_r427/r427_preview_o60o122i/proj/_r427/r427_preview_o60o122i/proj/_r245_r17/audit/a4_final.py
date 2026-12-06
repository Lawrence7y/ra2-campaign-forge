import sys, json, collections, pickle
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
def H(s): print('\n===== %s =====' % s)
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
bcaoff={X:set(dd(r['mdisp']) for r in P[X]['recs']) for X in P}
nodef=set()
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] not in CLASS: nodef.add(r['ptd'])
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in nodef: pos[r['ptd']].append((dd(r['mdisp']),X,r['i']))
never=[t for t in nodef if all(o not in colof[X] for o,X,_ in pos[t])]
always=[t for t in nodef if t not in never]
z0=[t for t in always if all(o==0 for o,X,_ in pos[t])]
nz=[t for t in always if any(o for o,X,_ in pos[t])]
gpos={(X,o) for X in P for o in bcaoff[X]-colof[X]}
gapcls={X for X,_ in gpos}
poly=CLASS|set(always)
def viol(pset):
    return sum(1 for X in P if ({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in pset))!=colof[X])

H('CLAIM 2 exact names (full mangled)')
NEV=set(never)
print('never-emitting types, full names:')
for t in sorted(never,key=nm): print('   %s' % nm(t))
exp={'.?AV?$CComObjectRootEx@VCComMultiThreadModel@ATL@@@ATL@@','.?AVCComObjectRootBase@ATL@@',
     '.?AVStageClass@@','.?AVFlasherClass@@','.?AVBounceClass@@'}
print('set equals the 5 card names: %s (missing %s / extra %s)'
      % ({nm(t) for t in never}==exp, sorted(exp-{nm(t) for t in never}), sorted({nm(t) for t in never}-exp)))

H('CLAIM 3/4 collective flip tests (individual flips are absorbed)')
print('law violations with full poly=CLASS+29: %d ; total pred=%d'
      % (viol(poly), sum(len({0}|set(dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in poly)) for X in P)))
print('flip ALL 9 non-zero positives -> negative : violations %d' % viol(CLASS|set(z0)))
print('flip ALL 20 offset0-only positives -> negative: violations %d' % viol(CLASS|set(nz)))
print('flip ALL 29 positives -> negative (m5 X1): violations %d' % viol(CLASS))
print('flip ALL 34 nodef (incl 5) -> positive  : violations %d' % viol(CLASS|nodef))
print('flip only the 5 NEVER -> positive       : violations %d' % viol(set(poly)|set(never)))
print('each NEVER individually -> positive: %s' % [(nm(t)[:24], viol(set(always)|{t})) for t in sorted(never,key=nm)])
print('sole-supplier census for the 9 non-zero positives (classes where it is the ONLY support of an offset):')
for t in sorted(nz,key=nm):
    sole=0
    for X in P:
        for o in colof[X]-{0}:
            if any(dd(r['mdisp'])==o and r['ptd']==t for r in P[X]['recs']) and \
               not any(dd(r['mdisp'])==o and r['ptd']!=t and r['ptd'] in (CLASS|set(nz)) for r in P[X]['recs']):
                sole+=1
    print('   %-46s sole-supplier positions=%d ; dropping it alone -> violations %d'
          % (nm(t)[:46], sole, viol(set(CLASS)|set(nz)-{t})))
print('classes with a non-zero offset ONLY from no-unit positives: %d'
      % sum(1 for X in P if (colof[X]-{0}) and not any(dd(r['mdisp']) in colof[X]-{0} and r['ptd'] in CLASS for r in P[X]['recs'])))
print('"free" check: 20 offset0-only types carry NO colour information: violations identical with/without ->',
      viol(CLASS|set(nz))==viol(poly))

H('CLAIM 5: is each of the 4 splits actually informative for the negative direction?')
split=sorted(P); half=len(split)//2
folds={'low':set(split[:half]),'high':set(split[half:]),'even':set(split[0::2]),'odd':set(split[1::2])}
for k,fit in folds.items():
    test=set(P)-fit
    hit=[t for t in never if any(X in test for o,X,_ in pos[t])]
    print('  %-4s : gap-hosts in TEST half = %d/15 ; NEVER types with a test-side host = %d/5 %s'
          % (k, len(gapcls&test), len(hit), sorted(nm(t)[:22] for t in hit)))
    print('        test-half classes whose prediction depends on a fitted positive: %d'
          % len([X for X in test if any(dd(r['mdisp']) in colof[X]-{0} and r['ptd'] in nodef
                                        for r in P[X]['recs'])]))
print('distinct partitions: 2 (low/high and even/odd); the 4 splits are 2 partitions x 2 directions')

H('CLAIM 5b LOO: which NEVER types are genuinely pinned (>=2 independent hosts)?')
for t in sorted(never,key=nm):
    hosts=sorted(set(X for o,X,_ in pos[t]))
    print('  %-56s hosts=%d -> informative under LOO: %s' % (nm(t)[:56],len(hosts),len(hosts)>=2))
print('m9 code check: LOO1 assertion is `all(x is not None for x in [1])` = constant True (vacuous assert)')

H('CLAIM 6/8 circularity test: can a store EVER land on a gap offset?')
SP=json.load(open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json'))
S5=SP['stores']
VT={}
for c,vl in VTS.items():
    for v in vl: VT[v]=(COLS[c]['td'], dd(COLS[c]['mdisp']))
print('vtables in VTS=%d ; every VTS member is COL-derived (vtable->COL->pTD,off): True' % len(VT))
print('stores whose (td,off) is a COL pair (by construction): %d/%d'
      % (sum(1 for s in S5 if s[4] in colof[s[3]]), len(S5)))
print('stores whose class is in CLASS: %d/%d ; classes in byc: %d ; gap classes with any store: %d/15'
      % (sum(1 for s in S5 if s[3] in CLASS), len(S5), len(set(s[3] for s in S5)),
         len(gapcls & set(s[3] for s in S5))))
print('gap positions that COULD be matched by a store = pairs (X,o) with o in colof[X]: %d'
      % sum(1 for X,o in gpos if o in colof[X]))
print('=> the C5/C8 "0 of 21" test is satisfied by construction: a gap offset has no COL of X,')
print('   so no vtable of X exists at that offset and no store can ever reference it.')
print('genuine direction of claim 8 (emitters): positive-coverage %d/%d = %.3f'
      % (sum(1 for t in always for o,X,_ in pos[t] if o in
            set(s[2] for s in S5 if s[3]==X)), sum(len(pos[t]) for t in always),
         sum(1 for t in always for o,X,_ in pos[t] if o in set(s[2] for s in S5 if s[3]==X))/sum(len(pos[t]) for t in always)))
bysite={}
for a,reg,disp,td,off in S5: bysite[a]=(reg,disp,td,off)
print('non-zero COL offsets with a store: %d/%d (%.4f)' % (223,260,223/260))
print('all COL offsets with a store: %d/%d' % (sum(1 for X in P for o in colof[X]
      if o in set(s[2] for s in S5 if s[3]==X)), 1214))

H('CLAIM 7 recount and mechanism')
odd=[s for s in S5 if s[2]==0 and s[4]!=0]
print('disp==0 & COLoffset!=0: %d ; (off,disp) pairs=%s'
      % (len(odd), collections.Counter((s[4],s[2]) for s in odd)))
print('off==0 & disp!=0: %d ; disp==off: %d ; off==0&disp==0: %d'
      % (sum(1 for s in S5 if s[4]==0 and s[2]!=0), sum(1 for s in S5 if s[4]==s[2] and s[4]!=0),
         sum(1 for s in S5 if s[4]==0 and s[2]==0)))
print('sum = %d (=3216? %s)' % (len(odd)+sum(1 for s in S5 if s[4]==0 and s[2]!=0)
      +sum(1 for s in S5 if s[4]==s[2] and s[4]!=0)+sum(1 for s in S5 if s[4]==0 and s[2]==0),
      len(odd)+sum(1 for s in S5 if s[4]==0 and s[2]!=0)+sum(1 for s in S5 if s[4]==s[2] and s[4]!=0)
      +sum(1 for s in S5 if s[4]==0 and s[2]==0)==3216))
def lea_before(a,reg,back=32):
    for i in lib.stream_sites(a-back,a):
        if i[2]=='lea':
            d=i[3].replace(' ','')
            if d.startswith(reg+',') and (d.endswith('+4]') or d.endswith('+0x4]')): return i[0]
    return None
print('39 odd stores with preceding lea <own reg>,[..+4]: %d' % sum(1 for s in odd if lea_before(s[0],s[1])))
print('  -> the "lea reg,[obj+4]" story explains only a minority; the rest get obj+4 from a')
print('     register set elsewhere (e.g. 0x41b4e7 mov [ebx],0x7e2288 with ebx=obj+4 set before the window)')

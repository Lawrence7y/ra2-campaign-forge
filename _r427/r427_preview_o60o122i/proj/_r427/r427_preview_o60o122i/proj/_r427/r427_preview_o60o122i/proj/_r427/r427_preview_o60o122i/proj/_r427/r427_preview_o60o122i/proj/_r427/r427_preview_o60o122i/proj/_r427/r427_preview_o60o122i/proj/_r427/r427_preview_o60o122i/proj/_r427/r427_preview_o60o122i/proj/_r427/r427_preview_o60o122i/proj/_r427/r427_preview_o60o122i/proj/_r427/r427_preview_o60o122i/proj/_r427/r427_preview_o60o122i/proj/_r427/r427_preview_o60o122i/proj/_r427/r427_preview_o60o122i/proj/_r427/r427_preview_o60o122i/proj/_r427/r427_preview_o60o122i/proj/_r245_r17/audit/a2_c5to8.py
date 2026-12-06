"""R245-A1 audit part 2: claims 5-8; independent .text store set from R232 scan.pkl."""
import sys, json, collections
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
tab=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in nodef: tab[r['ptd']].append((X,dd(r['mdisp'])))
never=[t for t in nodef if all(o not in colof[X] for o,X,_ in pos[t])]
always=[t for t in nodef if t not in never]
z0=[t for t in always if all(o==0 for o,X,_ in pos[t])]
nz=[t for t in always if any(o for o,X,_ in pos[t])]

H('CLAIM 5a: 4 half-splits -- CAN THEY FAIL AT ALL?')
# an offset is unobservable if no host class distinguishes it; test law's fragility directly
split=sorted(P); half=len(split)//2
folds={'low':set(split[:half]),'high':set(split[half:]),
       'even':set(split[0::2]),'odd':set(split[1::2])}
def fitpred(fit):
    tp=set()
    for t in nodef:
        sl=[(o,X) for o,X,_ in pos[t] if X in fit]
        if sl and any(o in colof[X] for o,X in sl): tp.add(t)
    return tp
for k,fit in folds.items():
    test=set(P)-fit
    tp=fitpred(fit)
    bad=[X for X in test if ({0}|set(dd(r['mdisp']) for r in P[X]['recs']
         if r['ptd'] in CLASS or r['ptd'] in tp))!=colof[X]]
    # null-model control: what if we guessed EVERY no-unit type negative?
    tp0=set()
    bad0=[X for X in test if ({0}|set(dd(r['mdisp']) for r in P[X]['recs']
          if r['ptd'] in CLASS or r['ptd'] in tp0))!=colof[X]]
    # and guessed EVERY no-unit type positive?
    bad1=[X for X in test if ({0}|set(dd(r['mdisp']) for r in P[X]['recs']))!=colof[X]]
    fn=sum(1 for t in never if any(X in fit for o,X,_ in pos[t]))
    seen=set([t for t in nodef if any(X in fit for o,X,_ in pos[t])])
    print('%-4s fit=%3d test=%3d | fitted-positive=%2d fitted-negative=%2d unobserved=%2d'
          ' | law-broken=%d | broken if ALL-negative=%d ALL-positive=%d'
          % (k,len(fit),len(test),len(tp),len([t for t in never if any(X in fit for o,X,_ in pos[t])]),
             len(nodef)-len(seen), len(bad), len(bad0), len(bad1)))
print('NOTE: test-set classes are only predictable if their non-zero offsets occur on a no-unit type')
print('      whose colour was fitted; negatives affect a test class only if that class hosts them.')
aff=sum(1 for X in P if any(r['ptd'] in never for r in P[X]['recs']))
print('classes that host at least one NEVER type: %d of %d' % (aff, len(P)))

H('CLAIM 5b: leave-one-out, is every NEVER type pinned by an independent host?')
for t in sorted(never,key=nm):
    hosts=sorted(set(X for o,X,_ in pos[t]))
    broke=0
    for Xh in hosts:
        fit=set(P)-{Xh}
        tp=fitpred(fit)
        if ({0}|set(dd(r['mdisp']) for r in P[Xh]['recs'] if r['ptd'] in CLASS or r['ptd'] in tp))!=colof[Xh]:
            broke+=1
    print('  %-56s hosts=%d ; held-out host mispredicted in %d/%d' % (nm(t)[:56],len(hosts),broke,len(hosts)))

H('CLAIM 6: independent store set from R232 scan.pkl')
VT={}
for c,vl in VTS.items():
    for v in vl: VT[v]=(COLS[c]['td'], dd(COLS[c]['mdisp']))
SP=json.load(open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json'))
S5=SP['stores']
print('stores.json: ninst=%d stores=%d neg-disp=%d classes=%d distinct(reg,disp)=%d'
      % (SP['ninst'], len(S5), sum(1 for s in S5 if s[2]<0), len(set(s[3] for s in S5)),
         len(set((s[1],s[2]) for s in S5))))
# independent: scan.pkl 'stores' = every dword imm store; keep those whose imm is a vftable VA
sc=lib.__dict__ and __import__('pickle').load(open('/home/t628/projects/ra2-campaign-forge/_r232_r17/scan.pkl','rb'))
ind=[(a,v) for a,v in sc['stores'] if v in VT]
print('R232 authoritative instruction stream: n_insns=%d ; dword-imm stores=%d ; of which vftable=%d'
      % (sc['n_insns'], len(sc['stores']), len(ind)))
sj=set(s[0] for s in S5); si=set(a for a,_ in ind)
print('site sets: stores.json=%d scan.pkl=%d common=%d only-json=%d only-scan=%d'
      % (len(sj),len(si),len(sj&si),len(sj-si),len(si-sj)))
print('  sample only-json:', sorted(hex(x) for x in list(sj-si))[:6])
print('  sample only-scan:', sorted(hex(x) for x in list(si-sj))[:6])
print('  imm agreement on common sites: %d' % sum(1 for a,v in ind if a in sj and
      [s for s in S5 if s[0]==a][0][3]==VT[v][0]))
print('NOTE ninst口径: stores.json linear-sweep=%d vs R232 endmap stream=%d (delta %d)'
      % (SP['ninst'], sc['n_insns'], sc['n_insns']-SP['ninst']))
byc=collections.defaultdict(set)
bysite={}
for a,reg,disp,td,off in S5:
    byc[td].add(disp); bysite[a]=(reg,disp,td,off)
gpos={(X,o) for X in P for o in bcaoff[X]-colof[X]}
print('gap positions=%d ; with a store disp in that class: %d'
      % (len(gpos), sum(1 for X,o in gpos if o in byc.get(X,set()))))
nzpos=[(X,o) for X in P for o in colof[X] if o]
nzhit=sum(1 for X,o in nzpos if o in byc.get(X,set()))
allpos=[(X,o) for X in P for o in colof[X]]
print('base rate non-zero: %d/%d = %.4f ; all COL: %d/%d = %.4f'
      % (nzhit,len(nzpos),nzhit/len(nzpos),
         sum(1 for X,o in allpos if o in byc.get(X,set())), len(allpos),
         sum(1 for X,o in allpos if o in byc.get(X,set()))/len(allpos)))

H('CLAIM 7: the 39 disp=0 / COL-offset=4 stores are the aggregate lea form')
odd=[s for s in S5 if not(s[4]==s[2] or s[4]==0)]
print('disp!=off and off!=0: %d ; all (off==4,disp==0): %s ; off-hist=%s'
      % (len(odd), all(s[4]==4 and s[2]==0 for s in odd), dict(collections.Counter(s[4] for s in odd))))
print('off==0 & disp==0 stores: %d ; off==disp stores: %d'
      % (sum(1 for s in S5 if s[4]==0 and s[2]==0), sum(1 for s in S5 if s[4]==s[2])))
# structural test: is there a `lea <store reg>,[<base>+4]` within 24 bytes before each odd site?
ok=0; det=[]
for a,reg,disp,td,off in odd:
    win=list(lib.stream_sites(a-24,a))
    hit=[i for i in win if i[2]=='lea' and i[3].replace(' ','').startswith(reg+',')
         and '+ 4]' in i[3].replace(' ','')]
    if hit: ok+=1
    else: det.append(hex(a))
print('odd stores with a preceding  lea %s,[..+4]  in the 24 bytes before: %d/%d' % ('<reg>',ok,len(odd)))
if det: print('   without:', det[:8])
print('--- bullet instance disasm ---')
for i in lib.stream_sites(0x4663f0, 0x466440):
    print('   %08x  %s %s' % (i[0], i[2], i[3]))
print('--- control: same test on 40 random ordinary stores ---')
import random; random.seed(7)
ctl=random.sample([s for s in S5 if s[4]==s[2] and s[2]!=0], 40)
o2=0
for a,reg,disp,td,off in ctl:
    win=list(lib.stream_sites(a-24,a))
    if [i for i in win if i[2]=='lea' and i[3].replace(' ','').startswith(reg+',')
        and '+ 4]' in i[3].replace(' ','')]: o2+=1
print('ordinary stores with the same lea pattern nearby: %d/40 (base rate for the 39/39 claim)' % o2)

H('CLAIM 8: per-type store separation, weighted')
rows=[]
for t in nodef:
    sl=pos[t]
    hosts=sorted(set(X for o,X,_ in sl))
    inf=[(o,X) for o,X,_ in sl if byc.get(X)]
    hit=sum(1 for o,X in inf if o in byc.get(X,set()))
    rows.append((nm(t),len(sl),len(hosts),len(inf),hit,t in never))
print('informative types (>=1 host with a store): %d of 34' % sum(1 for r in rows if r[3]))
for n,nsl,nh,ni,h,nv in sorted(rows,key=lambda r:(-r[5],-r[4],r[0])):
    print('   %-52s slots=%2d hosts=%2d informative=%2d stored=%2d %s'
          % (n[:52],nsl,nh,ni,h,'NEVER' if nv else ''))
ng=[r for r in rows if r[5]]; ps=[r for r in rows if not r[5]]
print('NEVER: informative types=%d ; total stored=%d ; total informative=%d'
      % (sum(1 for r in ng if r[3]), sum(r[4] for r in ng), sum(r[3] for r in ng)))
print('ALWAYS: types with informative>=1 and stored==0: %s'
      % [r[0][:40] for r in ps if r[3] and r[4]==0])
print('ALWAYS: total informative=%d stored=%d' % (sum(r[3] for r in ps), sum(r[4] for r in ps)))
print('ALWAYS informative types that are offset0-only: %s'
      % [r[0][:30] for r in ps if r[3] and r[0] in
         [nm(t)[:30] for t in z0]])
print('ALWAYS informative types with a non-zero-offset hit: %s'
      % [r[0][:40] for r in ps if r[4]])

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
nz=[t for t in nodef if t not in never and any(o for o,X,_ in pos[t])]
z0=[t for t in nodef if t not in never and all(o==0 for o,X,_ in pos[t])]
gpos={(X,o) for X in P for o in bcaoff[X]-colof[X]}
VT={}
for c,vl in VTS.items():
    for v in vl: VT[v]=(COLS[c]['td'], dd(COLS[c]['mdisp']))
SP=json.load(open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json'))
S5=SP['stores']

H('CLAIM 2 NAME CHECK (exact strings)')
want=['CComObjectRootEx<CComMultiThreadModel>','CComObjectRootBase','StageClass','FlasherClass','BounceClass']
names=sorted(nm(t) for t in never)
print('NEVER names as stored:'); [print('   ', n) for n in names]

H('CLAIM 7: recategorise all 3216 stores by (disp, COL offset)')
cat=collections.Counter()
for a,reg,disp,td,off in S5:
    cat[('disp=off' if disp==off else 'disp=0,off!=0' if disp==0 else 'off=0,disp!=0' if off==0 else 'other', off, disp)]+=1
rel=collections.Counter(k[0] for k in cat)
print('relation histogram:', dict(rel))
print('distinct (off,disp) pairs, non trivially-equal:')
for (r,off,disp),n in sorted(cat.items(), key=lambda kv:-kv[1]):
    if r!='disp=off': print('   %-16s off=%-6d disp=%-6d n=%d' % (r,off,disp,n))
ex=collections.defaultdict(list)
for a,reg,disp,td,off in S5:
    k='off=0,disp!=0' if (off==0 and disp!=0) else None
    if k and len(ex[k])<6: ex[k].append((a,reg,disp,td,off,nm(td)))
print('\nexamples off=0,disp!=0:')
for e in ex['off=0,disp!=0']:
    print('   site=0x%x reg=%s disp=%d td=0x%x off=%d %s' % e)
    for i in lib.stream_sites(e[0]-12, e[0]+8):
        print('       %08x  %s %s' % (i[0], i[2], i[3]))

H('CLAIM 7: lea-based aggregate form, corrected test (lea <same reg>,[..+4] in the 32 bytes before)')
odd=[s for s in S5 if s[2]==0 and s[4]!=0]
print('stores with disp==0 and COL offset!=0: %d ; off hist=%s'
      % (len(odd), dict(collections.Counter(s[4] for s in odd))))
def lea_before(a, reg, back=32):
    for i in lib.stream_sites(a-back, a):
        if i[2]=='lea':
            d=i[3].replace(' ','')
            if d.startswith(reg+',') and (d.endswith('+4]') or d.endswith('+0x4]')):
                return (i[0], d)
    return None
ok=0; no=[]
for a,reg,disp,td,off in odd:
    r=lea_before(a,reg)
    if r: ok+=1
    else: no.append((a,reg,disp,off,td))
print('with preceding lea <reg>,[..+4]: %d/%d' % (ok,len(odd)))
print('without: %d %s' % (len(no), [(hex(x[0]),x[1],x[3]) for x in no[:6]]))
if no:
    a,reg,disp,off,td=no[0]
    print('disasm around first unpaired case 0x%x:' % a)
    for i in lib.stream_sites(a-24,a+10): print('   %08x  %s %s' % (i[0],i[2],i[3]))
# companion: for each odd store is there an imm store of the col-offset-0 vtable to [base] nearby?
print('\nstructural check: an odd store must be preceded by a store of the SAME class\'s offset-0 vtable')
same=0
for a,reg,disp,td,off in odd:
    win=[i for i in lib.stream_sites(a-40,a+40) if i[2]=='mov' and 'dword ptr [' in i[3] and ', 0x' in i[3]]
    hit=False
    for i in win:
        try: v=int(i[3].split(', 0x')[-1].strip(),16)
        except ValueError: continue
        if v in VT and VT[v]==(td,0): hit=True
    same+=hit
print('odd stores with a same-class offset-0 vtable store within +-40 bytes: %d/%d' % (same,len(odd)))
ctl=[s for s in S5 if s[4]==s[2] and s[4]!=0][:200]
def has_off0_near(a, td):
    for i in lib.stream_sites(a-40,a+40):
        if i[2]!='mov' or ', 0x' not in i[3]: continue
        try: v=int(i[3].split(', 0x')[-1].strip(),16)
        except ValueError: continue
        if v in VT and VT[v]==(td,0): return True
    return False
print('control (200 ordinary non-zero-offset stores) with a same-class offset-0 store nearby: %d/200'
      % sum(1 for a,reg,disp,td,off in ctl if has_off0_near(a,td)))
print('odd-39 same-class offset-0 store nearby: %d/39'
      % sum(1 for a,reg,disp,td,off in odd if has_off0_near(a,td)))

H('CLAIM 6b: the 2513 sites present in scan.pkl but absent from stores.json')
sc=pickle.load(open('/home/t628/projects/ra2-campaign-forge/_r232_r17/scan.pkl','rb'))
ind=[(a,v) for a,v in sc['stores'] if v in VT]
sj=set(s[0] for s in S5)
only=[(a,v) for a,v in ind if a not in sj]
print('only-scan sites=%d' % len(only))
print('sample disasm of 8 only-scan sites:')
for a,v in only[:8]:
    print('  site 0x%x  imm vftable 0x%x -> class 0x%x %s off=%d' % (a,v,VT[v][0],nm(VT[v][0])[:38],VT[v][1]))
    for i in lib.stream_sites(a-6,a+7): print('      %08x %s %s' % (i[0],i[2],i[3]))

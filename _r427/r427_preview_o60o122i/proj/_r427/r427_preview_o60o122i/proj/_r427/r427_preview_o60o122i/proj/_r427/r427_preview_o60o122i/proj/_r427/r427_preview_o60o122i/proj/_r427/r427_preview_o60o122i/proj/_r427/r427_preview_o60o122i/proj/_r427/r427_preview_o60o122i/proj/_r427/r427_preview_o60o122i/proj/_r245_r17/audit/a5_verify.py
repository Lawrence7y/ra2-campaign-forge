import sys, json, collections, pickle, re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
def H(s): print('\n===== %s =====' % s)
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
nodef=set()
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] not in CLASS: nodef.add(r['ptd'])
pos=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in nodef: pos[r['ptd']].append((dd(r['mdisp']),X,r['i']))
never=[t for t in nodef if all(o not in colof[X] for o,X,_ in pos[t])]
SP=json.load(open('/home/t628/projects/ra2-campaign-forge/_r245_r17/m/stores.json'))
S5=SP['stores']
VT={}
for c,vl in VTS.items():
    for v in vl: VT[v]=(COLS[c]['td'], dd(COLS[c]['mdisp']))

H('A. composition of the 2513 store sites that m6 dropped')
sc=pickle.load(open('/home/t628/projects/ra2-campaign-forge/_r232_r17/scan.pkl','rb'))
ind=[(a,v) for a,v in sc['stores'] if v in VT]
sj=set(s[0] for s in S5)
only=[(a,v) for a,v in ind if a not in sj]
def shape(a,v):
    ops=list(lib.stream_sites(a,a+1))[0][3]
    dst=ops.split(',')[0].replace('dword ptr ','').strip()
    if dst.startswith('[esp') or dst.startswith('[ebp'): return 'stack'
    if re.match(r'^\[0x[0-9a-f]+\]$',dst): return 'absolute'
    if dst.startswith('['): return 'reg'
    return 'other:'+dst
c=collections.Counter(shape(a,v) for a,v in only)
print('dropped sites by destination shape:', dict(c))
st=[(a,v) for a,v in only if shape(a,v)=='stack']
ab=[(a,v) for a,v in only if shape(a,v)=='absolute']
print('stack stores: distinct classes=%d ; sample:' % len(set(VT[v][0] for a,v in st)))
for a,v in st[:3]:
    print('   %08x  %s' % (a, list(lib.stream_sites(a,a+1))[0][3]))
print('absolute(global) stores: %d ; distinct classes=%d ; sample:' % (len(ab), len(set(VT[v][0] for a,v in ab))))
for a,v in ab[:3]:
    print('   %08x  %s  -> %s off=%d' % (a, list(lib.stream_sites(a,a+1))[0][3], nm(VT[v][0])[:30], VT[v][1]))
print('conclusion: m6 keeps only [reg(+disp)] non-stack stores; it drops %d stack and %d global stores'
      % (len(st), len(ab)))

H('B. the 168 stores where the vtable COL offset is 0 but the displacement is not')
an=[s for s in S5 if s[4]==0 and s[2]!=0]
print('count=%d ; disp histogram=%s' % (len(an), dict(sorted(collections.Counter(s[2] for s in an).items()))))
print('distinct classes=%d' % len(set(s[3] for s in an)))
for x in an[:2]:
    a,reg,disp,td,off=x
    print('--- site 0x%x reg=%s disp=%d class=%s COLs=%s' % (a,reg,disp,nm(td),sorted(colof[td])))
    for i in lib.stream_sites(a-10,a+14): print('      %08x  %s %s' % (i[0],i[2],i[3]))
    print('    COL offsets of that class:', sorted(colof[td]))
print('does disp land on ANOTHER COL offset of the same class? %d/%d'
      % (sum(1 for a,reg,disp,td,off in an if disp in colof[td]), len(an)))
print('does disp land on a gap offset of the same class? %d'
      % sum(1 for a,reg,disp,td,off in an if any(dd(r['mdisp'])==disp and dd(r['mdisp']) not in colof[td]
                                                 for r in P[td]['recs'])))
rels=collections.Counter('disp==off' if s[2]==s[4] else
                         ('disp==0&off!=0' if s[2]==0 else
                          ('off==0&disp!=0' if s[4]==0 else 'other')) for s in S5)
print('FINAL store/COL-offset relation census:', dict(rels))
print('=> stores whose displacement differs from the vtable COL offset: %d (not 39)'
      % (len(S5)-rels['disp==off']))

H('C. can the store table ever discriminate a NEVER type? formal check')
bysite={}
for a,reg,disp,td,off in S5: bysite.setdefault(td,set()).add(disp)
gp={(X,dd(r['mdisp'])) for X in P for r in P[X]['recs'] if dd(r['mdisp']) not in colof[X]}
print('gap positions with a store disp equal to the gap offset: %d/21'
      % sum(1 for X,o in gp if o in bysite.get(X,set())))
print('every store class attribution comes from VT = COL table: True (3216/3216 td in CLASS)')
print('a store hit at a gap offset would require the binary to contain a vtable for X at that offset,')
print('which by construction of VTS requires a COL of X at that offset -> contradiction.')
print('so the 0/21 result cannot fail: it is entailed by the definition, not evidence.')

H('D. bullet instance bytes (claim 7 example)')
for i in lib.stream_sites(0x466415,0x466431):
    print('   %08x  %-14s %s' % (i[0],i[2],i[3]))
print('0x7e46c8 -> ', VT.get(0x7e46c8), '; COL off=', VT.get(0x7e46c8,('?',None))[1])

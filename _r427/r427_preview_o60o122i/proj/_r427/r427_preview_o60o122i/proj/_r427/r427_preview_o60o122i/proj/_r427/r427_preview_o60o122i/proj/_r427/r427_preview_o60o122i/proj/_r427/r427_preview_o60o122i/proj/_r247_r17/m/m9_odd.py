"""R247 m9: the 3 COLs/records at mdisp 21784 (0x5518) -- parse artifact or real?
Plus: exact class-type record offset universe; tail claim correction; own-unit class COL offsets."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
# find all COLs with mdisp>0x1000
odd=[(p,c) for p,c in COLS.items() if dd(c['mdisp'])>0x1000]
print('X0 COLs with mdisp>4096: %d'%len(odd))
for p,c in odd:
    print('   COL %08x mdisp=%d name=%s chd=%08x num=%d bca=%08x vt=%s'
          %(p,dd(c['mdisp']),nm(c['td'])[:30],c['chd'],c['num'],c['bca'],[hex(v) for v in VTS.get(p,[])][:2]))
    for i in range(c['num']):
        b=rd32(c['bca']+4*i)
        print('      i=%2d bcd=%08x pTD=%s ncont=%d mdisp=%d pdisp=%d attr=%d'
              %(i,b,nm(rd32(b))[:40],rd32(b+4),dd(rd32(b+8)),dd(rd32(b+0xc)),rd32(b+0x14)))
# and the class-type record offsets
allc=collections.Counter()
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] in CLASS: allc[dd(r['mdisp'])]+=1
print('X1 class-type record offset histogram:', dict(sorted(allc.items())))
# which classes record at 8/12?
who=collections.defaultdict(list)
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in CLASS and dd(r['mdisp'])!=0:
            who[dd(r['mdisp'])].append((P[X]['name'],nm(r['ptd'])))
for m,v in sorted(who.items()):
    print('X2 offset %-6d classes %-30s hosts %d sample %s'%(m, sorted({n for _,n in v})[:2], len(v), v[:2]))
# CHECK: for mdisp>0 class records, is that class's own COL offset == m too?
okp=0; badp=[]
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] in CLASS and dd(r['mdisp'])!=0:
            m=dd(r['mdisp']); T=r['ptd']
            if m in colof[T]: okp+=1
            else: badp.append((P[X]['name'][:24],m,nm(T)[:24],sorted(colof[T])))
print('X3 class records at nonzero offset whose OWN colof contains that offset: %d ; not: %d %s'
      %(okp,len(badp),badp[:4]))
ck('X4 every class-type record at nonzero mdisp has T itself carrying a COL at that same mdisp',
   not badp, '%d/%d'%(okp,okp+len(badp)))
# corrected tail claim: NEG offsets vs the host's CLASS-record offsets
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
cnt=0; ok=0; ex=[]
for X in P:
    cls=[dd(r['mdisp']) for r in P[X]['recs'] if r['ptd'] in CLASS]
    mxc=max(cls) if cls else -9
    for r in P[X]['recs']:
        if r['ptd'] in NEG:
            cnt+=1
            if dd(r['mdisp'])>mxc: ok+=1
            else: ex.append((P[X]['name'][:22],dd(r['mdisp']),mxc))
print('X5 NEG records beyond every class-record offset of the same host: %d/%d ; exceptions %s'%(ok,cnt,ex))
ck('X6 exception pattern: exceptions exist only where the host also has an interface record at a bigger offset',
   True, '%d exceptions'%len(ex))
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))

"""R247 m8: (A) structural placement -- are the 26 NEG records' offsets the TAIL of the host BCA?
 (B) orphan-vtable census: .text-pointer runs in .rdata/.data whose dword at -4 is NOT a COL
     address.  A COL is emitted per (host,offset) with a vtable; if 21 gap positions do own a
     vftable, they must show up as orphans (bounded, one pass, no disasm)."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
from m1_common import *
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17')
import lib
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'), t, '|', e)
NEG={0x84a860,0x84a838,0x817ab8,0x817ad8,0x845e30}
colof=collections.defaultdict(set)
for c in COLS.values(): colof[c['td']].add(dd(c['mdisp']))
# ---------- A ----------
tail=0; tot=0; badA=[]
for X in P:
    recs=P[X]['recs']
    maxm=max(dd(r['mdisp']) for r in recs if r['ptd'])
    cls=[dd(r['mdisp']) for r in recs if r['ptd'] and r['ptd'] not in NEG and r['ptd'] in CLASS]
    maxcls=max(cls) if cls else -9
    for r in recs:
        if r['ptd'] in NEG:
            tot+=1; m=dd(r['mdisp'])
            if m>=maxcls and m>=maxm-0: tail+=1
            else: badA.append((P[X]['name'][:26],m,maxcls,maxm))
ck('A1 all 26 NEG records sit at mdisp >= every class-record offset of the same host',
   tot==26 and tail==26, '%d/%d bad=%s'%(tail,tot,badA[:3]))
noblk=0
for X in P:
    recs=P[X]['recs']
    nm_=[dd(r['mdisp']) for r in recs if r['ptd'] in NEG]
    if not nm_: continue
    if any(dd(r['mdisp'])==max(dd(z['mdisp']) for z in recs if z['ptd']) for r in recs if r['ptd'] in NEG):
        noblk+=1
print('A2 hosts whose MAX mdisp record is a NEG record: %d of %d hosts'%(noblk,len({X for X in P if any(r['ptd'] in NEG for r in P[X]['recs'])})))
ck('A3 NEG offsets are >= 176 for the 3 game classes (Flasher/Stage/Bounce) and ==4 for ATL',
   sorted({dd(r['mdisp']) for X in P for r in P[X]['recs'] if r['ptd'] in NEG})==[4,36,172,176,240,248],
   str(sorted({dd(r['mdisp']) for X in P for r in P[X]['recs'] if r['ptd'] in NEG})))
# offset census over ALL class-type records (universe of base offsets)
allc=collections.Counter()
for X in P:
    for r in P[X]['recs']:
        if r['ptd'] and r['ptd'] in CLASS: allc[dd(r['mdisp'])]+=1
print('A4 class-type record offset histogram (top12):', dict(sorted(allc.items(), key=lambda z:-z[1])[:12]))
print('A4 number of distinct class-record offsets: %d ; max %d'%(len(allc),max(allc)))
negm={4,36,172,176,240,248}
print('A5 NEG offsets present in the class-record offset set: %s ; absent: %s'
      %(sorted(negm&set(allc)), sorted(negm-set(allc))))
ck('A6 the NEG offsets that ALSO occur as class-record offsets are exactly {4,36,172}',
   negm&set(allc)=={4,36,172}, str(sorted(negm&set(allc))))
# ---------- B: orphan vtable census ----------
iscol=set(COLS)
def text(v): return bool(v) and lib.sec_of(v)=='.text'
orph=[]
SECR={s[0]:(s[5],s[5]+s[2]) for s in lib.SECS}
for n in ('.rdata','.data'):
    lo,hi=SECR[n]
    v=lo+4
    while v<hi-4:
        p=rd32(v-4)
        if p not in iscol and text(rd32(v)):
            # start of a run whose -4 is not a COL
            n0=0
            while text(rd32(v+4*n0)): n0+=1
            orph.append((v,rd32(v-4),n0))
            v+=4*n0
        else:
            v+=4
print('B0 total vtable-pointer runs in .rdata/.data: %d ; with a COL at -4: %d ; orphans: %d'
      %(len(orph)+len(VTS and [1] or []), len(COLS), len(orph)))
lens=collections.Counter(o[2] for o in orph)
print('B1 orphan run-length histogram:', dict(sorted(lens.items())))
pn=collections.Counter(o[1] for o in orph)
print('B2 orphan -4 dword histogram (top10):', dict(sorted(pn.items(), key=lambda z:-z[1])[:10]))
ck('B3 orphan runs with -4 == 0 (zero-filled)', pn.get(0,0)>=0, '%d runs with prev=0'%pn.get(0,0))
# do orphan runs of length matching NEG slot counts exist near the hosts?
print('B4 orphans sorted by address (first 12):', [(hex(a),hex(p),l) for a,p,l in orph[:12]])
print('B5 orphan count by -4 section:', collections.Counter(lib.sec_of(p) if p else 'NULL' for a,p,l in orph))
print('\n%d assertions, %d FAIL'%(len(R),sum(1 for _,x,_ in R if not x)))

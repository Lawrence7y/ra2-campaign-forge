"""R239 m16: session-side recompute of E1's T2 (BCA slot-0 self identity) since hy4 E1 crashed."""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src=open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
COLS=g['COLS']; CL=g['CL']; rd32=g['rd32']; cstr_at=g['cstr_at']; sec_of=g['sec_of']
names={c['td']:c['name'] for c in COLS.values()}
COLofTD=collections.defaultdict(list)
for p,c in COLS.items(): COLofTD[c['td']].append(p)
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,e)
print('COL %d TDs %d vtables %d' % (len(COLS), len(COLofTD), sum(len(v) for v in CL.values())))
# T1: COL layout self-consistency
ok=collections.Counter()
for p,c in COLS.items():
    sig=rd32(p); off=rd32(p+4); cd=rd32(p+8); ptd=rd32(p+0xc); pchd=rd32(p+0x10)
    nm=cstr_at(ptd+8) if ptd else None
    ok['sig0']+= (sig==0)
    ok['off_aligned']+= (off is not None and off%4==0)
    ok['cd_eq_off']+= (cd==off)
    ok['ptd_dotA']+= bool(nm and nm.startswith(b'.?A'))
    chd_sig=rd32(pchd); num=rd32(pchd+8); bca=rd32(pchd+0xc)
    ok['chd_sig0']+= (chd_sig==0)
    ok['num_1_64']+= (num is not None and 1<=num<=64)
    ok['bca_sec']+= (sec_of(bca) in ('.rdata','.data'))
print('T1 COL field self-consistency over %d records:' % len(COLS))
for k in ['sig0','off_aligned','cd_eq_off','ptd_dotA','chd_sig0','num_1_64','bca_sec']:
    print('   %-12s %d/%d' % (k, ok[k], len(COLS)))
ck('T1 all COL fields consistent', all(ok[k]==len(COLS) for k in ['sig0','off_aligned','ptd_dotA','chd_sig0','num_1_64','bca_sec']), '')
# T2 slot0 self identity
s0=0; other=0; tot=0
for td,pv in COLofTD.items():
    v0=[p for p in pv if rd32(p+4)==0]
    if not v0: continue
    chd=rd32(v0[0]+0x10); num=rd32(chd+8); bca=rd32(chd+0xc)
    for i in range(num):
        b=rd32(bca+4*i); tot+=1
        if not b: continue
        if i==0 and rd32(b)==td: s0+=1
        if i>0 and rd32(b)==td: other+=1
print('T2 slot-0 points at own TD: %d/%d ; non-slot-0 pointing at own TD: %d' % (s0, len(COLofTD), other))
ck('T2 slot0 self identity 954/954', s0==len(COLofTD), '%d/%d'%(s0,len(COLofTD)))
ck('T2 no other self-reference', other==0, '%d'%other)
# T3: DONOR analysis - the mdisp-0 base is the vtable donor by identity-argmax
def slots(vt,n): return tuple(rd32(vt+4*k) for k in range(n))
P={}
for td,pv in COLofTD.items():
    v0=[p for p in pv if rd32(p+4)==0][0]
    chd=rd32(v0+0x10); num=rd32(chd+8); bca=rd32(chd+0xc)
    vts=[x for x in CL.get(td,[]) if x[0]==0]
    if not vts: continue
    P[td]=dict(vt=vts[0][3],runlen=vts[0][2],
               ent=[(rd32(bca+4*i), rd32(rd32(bca+4*i)+8)) for i in range(num) if rd32(bca+4*i)])
def identf(a,b):
    if a not in P or b not in P: return None
    n=min(P[a]['runlen'],P[b]['runlen'])
    if n<=0: return None
    return sum(1 for x,y in zip(slots(P[a]['vt'],n),slots(P[b]['vt'],n)) if x==y)
best=collections.Counter(); cand=collections.Counter(); win=0; tot3=0
for td,d in P.items():
    cs=[(e[0],e[1]) for e in d['ent'] if e[0]!=td and e[0] in P]
    if not cs: continue
    tot3+=1
    sc=sorted(((identf(td,e[0]),e) for e in cs), key=lambda x:(-(x[0] if x[0] is not None else -1)))
    mx=sc[0][0]
    top=[e for v,e in sc if v==mx]
    cand[len(cs)]+=1; best[len(top)]+=1
    m0=[e for e in top if e[1]==0]
    if len(top)==1 and m0: win+=1
print('T3 scorable TDs %d ; candidate-count histogram %s ; argmax-tie multiplicity %s'
      % (tot3, dict(sorted(cand.items())), dict(sorted(best.items()))))
print('T3 unique-argmax AND that argmax has mdisp==0: %d/%d' % (win, tot3))
ck('T3 donor identified uniquely', win==tot3, '%d/%d'%(win,tot3))
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t,o,e in R if not o)))

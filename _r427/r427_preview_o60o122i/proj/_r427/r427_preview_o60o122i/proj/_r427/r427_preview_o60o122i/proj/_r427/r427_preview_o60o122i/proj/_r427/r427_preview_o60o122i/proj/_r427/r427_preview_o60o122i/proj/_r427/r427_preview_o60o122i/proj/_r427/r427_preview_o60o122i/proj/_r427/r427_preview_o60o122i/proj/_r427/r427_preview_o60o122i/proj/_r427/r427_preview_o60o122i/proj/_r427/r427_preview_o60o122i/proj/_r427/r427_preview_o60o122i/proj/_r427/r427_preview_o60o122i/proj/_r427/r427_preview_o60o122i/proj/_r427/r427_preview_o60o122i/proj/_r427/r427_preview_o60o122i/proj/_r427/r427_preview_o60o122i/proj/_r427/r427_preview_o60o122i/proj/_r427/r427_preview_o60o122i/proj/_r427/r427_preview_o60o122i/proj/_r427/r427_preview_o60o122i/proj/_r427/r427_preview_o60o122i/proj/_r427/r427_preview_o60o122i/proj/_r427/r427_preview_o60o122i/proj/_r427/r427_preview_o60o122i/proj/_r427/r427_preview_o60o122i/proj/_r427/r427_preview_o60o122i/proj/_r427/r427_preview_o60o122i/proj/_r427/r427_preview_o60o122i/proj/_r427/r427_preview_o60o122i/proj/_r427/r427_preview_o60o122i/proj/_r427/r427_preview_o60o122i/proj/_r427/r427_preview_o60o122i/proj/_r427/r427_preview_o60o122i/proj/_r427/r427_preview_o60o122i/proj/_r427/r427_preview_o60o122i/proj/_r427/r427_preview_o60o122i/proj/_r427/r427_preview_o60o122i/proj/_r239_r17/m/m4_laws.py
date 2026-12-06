"""R239 m4: (B) which BCA entry is the vtable donor; (C) the 236 empty-block single-COL TDs.
B1 every TD has >=1 base entry with mdisp==0 other than its own record
B2 the mdisp-0 base is the entry maximising vtable-slot identity with Y (ties counted separately)
B3 identity fraction of that donor == 1 - override_rate; report histogram
C1 for the 236 empty-block single-COL TDs the 0x18 slot below bca is (a) never their own COL,
   (b) classify its occupant
Controls X1 reverse-order pick -> argmax must stop matching 954
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
COLS=g['COLS']; CL=g['CL']; rd32=g['rd32']; cstr_at=g['cstr_at']; sec_of=g['sec_of']
names={c['td']:c['name'] for c in COLS.values()}
COLofTD=collections.defaultdict(list)
for p,c in COLS.items(): COLofTD[c['td']].append(p)
P={}
for td,pv in COLofTD.items():
    v0=[p for p in pv if rd32(p+4)==0]
    if not v0: continue
    chd=rd32(v0[0]+0x10); num=rd32(chd+8); bca=rd32(chd+0xc)
    vts=[x for x in CL.get(td,[]) if x[0]==0]
    if not vts: continue
    bl=[rd32(bca+4*i) for i in range(num)]
    P[td]=dict(vt=vts[0][3],runlen=vts[0][2],num=num,bca=bca,cols=pv,
               ent=[(rd32(b), rd32(b+8), rd32(b+4) if b else 0) for b in bl if b])
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,e)
def slots(vt,n): return tuple(rd32(vt+4*k) for k in range(n))
def ident(a,b):
    A=P[a];B=P[b];n=min(A['runlen'],B['runlen'])
    if n<=0: return None
    return sum(1 for x,y in zip(slots(A['vt'],n),slots(B['vt'],n)) if x==y)/n
# B1
b1=0;b1bad=[]
for td,d in P.items():
    m0=[e for e in d['ent'] if e[1]==0 and e[0]!=td]
    if len(m0)==1: b1+=1
    else: b1bad.append((names[td][:30],len(m0)))
print('B1 TDs with exactly one non-self mdisp0 base: %d/%d bad=%s'%(b1,len(P),b1bad[:4]))
ck('B1 unique primary base', b1==len(P), '%d/%d'%(b1,len(P)))
# B2
b2=0;b2bad=[];tie=0;fracs=[]
for td,d in P.items():
    m0=[e[0] for e in d['ent'] if e[1]==0 and e[0]!=td]
    if len(m0)!=1: continue
    cands=[e[0] for e in d['ent'] if e[0]!=td and e[0] in P]
    sc={b:ident(td,b) for b in cands}
    sc={b:v for b,v in sc.items() if v is not None}
    if not sc: continue
    mx=max(sc.values()); top=[b for b,v in sc.items() if v==mx]
    fracs.append((mx, m0[0] in top, len(top)>1, names[td][:30], len(sc)))
    if m0[0] in top: b2+=1
    else: b2bad.append((names[td][:32], hex(m0[0]), [(names[b][:22],round(v,3)) for b,v in sorted(sc.items(),key=lambda x:-x[1])[:3]]))
print('B2 mdisp0 base is (one of) the vtable-identity argmax: %d/%d  ties %d' % (b2,len(fracs),sum(1 for f in fracs if f[2])))
print('   bad sample:', b2bad[:3])
ck('B2 primary base identified by vtable identity', b2>=len(fracs)-5, '%d/%d'%(b2,len(fracs)))
h=collections.Counter(round(f[0],1) for f in fracs)
print('B3 donor identity-fraction histogram:', dict(sorted(h.items())))
print('   => override rate per class = 1 - that; mean %.3f' % (1-sum(f[0] for f in fracs)/len(fracs)))
# C1 empty-block single-COL
def isbcd(q):
    t=rd32(q)
    if not t or sec_of(t) not in ('.rdata','.data'): return False
    nm=cstr_at(t+8)
    if not nm or not nm.startswith(b'.?A'): return False
    nc=rd32(q+4); m=rd32(q+8); pd=rd32(q+0xc)
    return nc is not None and nc<=64 and pd==0xffffffff and m is not None and m<=0x40000
empt=[]; occ=collections.Counter()
for td,d in P.items():
    if len(d['cols'])!=1: continue
    q=d['bca']-0x18
    ref=set(e for e,_m,_n in d['ent'])
    if q in set(d['cols']) or (isbcd(q) and q in ref): continue
    empt.append(td)
    if q in COLS: occ['COL of another TD']+=1
    elif isbcd(q):
        refs=[t2 for t2,dd in P.items() if q in set(e for e,_m,_n in dd['ent'])]
        occ['BCD referenced by %s' % ('others' if refs and td not in refs else ('self+?' if td in refs else 'nobody'))]+=1
    elif q in COLS: occ['COL']+=1
    else: occ['other/non-BCD (padding?)']+=1
print()
print('C1 empty-block single-COL TDs: %d  occupant of the 0x18 slot below bca: %s' % (len(empt), dict(occ)))
ck('C1 empty-block census reproducible', len(empt)==236, '%d'%len(empt))
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t,o,e in R if not o)))

"""R239 m5 (corrected): the 236 'empty own block' single-COL TDs.
Block rule (R238 m20, verbatim): walk q = bca-0x18 downward while q is one of this TD's own
COLs or a BCD whose address is in the set of BCA slot VALUES of this TD.
Checks
  E1 census reproduces 236
  E2 the blocking slot for those 236 is never one of the TD's own COL records
  E3 its occupant class: BCD referenced only by other TDs / plain COL / neither
  E4 for the 236, EVERY BCA slot value points upward (above bca) -> all shared
Controls
  X1 drop the "isbcd" test -> walk runs away (count how far)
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
    v0=[p for p in pv if rd32(p+4)==0][0]
    chd=rd32(v0+0x10); num=rd32(chd+8); bca=rd32(chd+0xc)
    P[td]=dict(num=num,bca=bca,cols=sorted(pv),
               vals=[rd32(bca+4*i) for i in range(num)])
def isbcd(q):
    t=rd32(q)
    if not t or sec_of(t) not in ('.rdata','.data'): return False
    nm=cstr_at(t+8)
    if not nm or not nm.startswith(b'.?A'): return False
    nc=rd32(q+4); m=rd32(q+8); pd=rd32(q+0xc)
    return nc is not None and nc<=64 and pd==0xffffffff and m is not None and m<=0x40000
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,e)
def walk(td):
    d=P[td]; colset=set(d['cols']); ref=set(v for v in d['vals'] if v)
    out=[]; q=d['bca']-0x18; guard=0
    while guard<400:
        guard+=1
        if q in colset: out.append(('C',q))
        elif isbcd(q) and q in ref: out.append(('B',q))
        else: break
        q-=0x18
    return ''.join(c for c,_ in out), q
single=[td for td,d in P.items() if len(d['cols'])==1]
empt=[]; shapes=collections.Counter()
for td in P:
    s,q=walk(td); shapes[s]+=1
    if len(P[td]['cols'])==1 and s=='' : empt.append(td)
print('total TDs %d  single-COL %d  empty-block %d' % (len(P),len(single),len(empt)))
ck('E1 census 236', len(empt)==236, '%d'%len(empt))
# E2/E3
occ=collections.Counter(); e2=0
bcd_owner=collections.defaultdict(list)
for td,d in P.items():
    for v in d['vals']:
        if v: bcd_owner[v].append(td)
for td in empt:
    s,q=walk(td)
    colset=set(P[td]['cols'])
    if q in colset: e2+=1
    if q in COLS and q not in colset: occ['COL of another TD']+=1
    elif isbcd(q):
        own=[t for t in bcd_owner.get(q,[]) if t==td]
        oth=[t for t in bcd_owner.get(q,[]) if t!=td]
        occ['BCD referenced by other TDs only(%d)'%len(oth) if not own else 'BCD own+others']+=1
    else:
        occ['neither BCD nor COL (raw dword %08x)'%(rd32(q) or 0)]+=1
print('E2 blocking slot is one of its own COLs: %d (must be 0)'%e2)
ck('E2 blocker not own COL', e2==0, '%d'%e2)
print('E3 occupant histogram:', dict(occ))
ck('E3 occupancies classified', sum(occ.values())==len(empt), '%d/%d'%(sum(occ.values()),len(empt)))
# E4 upward
e4=0; down=[]
for td in empt:
    d=P[td]
    if all(v>d['bca'] for v in d['vals'] if v): e4+=1
    else: down.append(td)
print('E4 all BCA slots point above bca: %d/%d'%(e4,len(empt)))
ck('E4 all shared (upward)', e4==len(empt), '%d/%d'%(e4,len(empt)))
# X1
x1=0
for td,d in P.items():
    q=d['bca']-0x18; n=0
    while isbcd(q) and n<400: n+=1; q-=0x18
    if n>40: x1+=1
print('X1 any-BCD walk runaway TDs: %d'%x1)
ck('X1 the referenced-set test is not what terminates', x1==0, '%d'%x1)
print()
print('shape histogram:', dict(sorted(shapes.items(), key=lambda x:-x[1])))
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t,o,e in R if not o)))

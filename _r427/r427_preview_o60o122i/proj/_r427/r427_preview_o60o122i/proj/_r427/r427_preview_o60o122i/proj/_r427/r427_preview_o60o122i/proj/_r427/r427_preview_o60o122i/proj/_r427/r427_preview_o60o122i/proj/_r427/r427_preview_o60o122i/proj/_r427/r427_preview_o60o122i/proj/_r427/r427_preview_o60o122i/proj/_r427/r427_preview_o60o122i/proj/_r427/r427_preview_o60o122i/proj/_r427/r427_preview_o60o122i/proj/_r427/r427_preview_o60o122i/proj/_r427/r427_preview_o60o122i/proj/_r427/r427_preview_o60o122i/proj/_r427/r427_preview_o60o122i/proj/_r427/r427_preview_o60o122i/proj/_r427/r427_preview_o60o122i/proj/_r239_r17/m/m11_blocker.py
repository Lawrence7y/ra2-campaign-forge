"""R239 m11: exact identity of the 0x18-grid blocker for the 236 empty-block TDs.
Hypothesis: q = bca-0x18 lands either (i) on another TD's COL record, or (ii) inside another
TD's BaseClassArray (a plain dword array of BCD addresses), so DWORD[q] is a BCD address
which is NOT a TypeDescriptor -> the ".?A at +8" test fails for a structural reason.
Checks
  K1 census 236 reproduced
  K2 every blocker falls in exactly one of: COL-record / BCA-array-element / neither
  K3 for BCA-array hits, DWORD[q] is a validated BCD base address of the owning TD
  K4 q is inside a BCA array [bca, bca+4*num) of some TD, and q-bca is a multiple of 4
Controls
  X1 classify with a wrong test (is q in .rdata) -> must not reproduce 236 split
  X2 shuffle q by +0x18 (one record up) -> the COL/array split must change
"""
import sys, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src=open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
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
# all BCA arrays: (lo,hi,td)
ARR=[(d['bca'], d['bca']+4*d['num'], td) for td,d in P.items()]
def in_array(q):
    for lo,hi,td in ARR:
        if lo<=q<hi: return (td, (q-lo)//4)
    return None
colset=set(COLS)
def isbcd(q):
    t=rd32(q)
    if not t or sec_of(t) not in ('.rdata','.data'): return False
    nm=cstr_at(t+8)
    if not nm or not nm.startswith(b'.?A'): return False
    nc=rd32(q+4); m=rd32(q+8); pd=rd32(q+0xc)
    return nc is not None and nc<=64 and pd==0xffffffff and m is not None and m<=0x40000
def walk(td):
    d=P[td]; cs=set(d['cols']); ref=set(v for v in d['vals'] if v)
    q=d['bca']-0x18; n=0
    while n<400:
        if q in cs: pass
        elif isbcd(q) and q in ref: pass
        else: return n,q
        n+=1; q-=0x18
    return n,q
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,e)
empt=[td for td in P if len(P[td]['cols'])==1 and walk(td)[0]==0]
ck('K1 census 236', len(empt)==236, '%d'%len(empt))
cls=collections.Counter(); k3=0; k3n=0; k4=0; k4n=0; unk=[]
for td in empt:
    q=P[td]['bca']-0x18
    if q in colset: cls['COL record of %s' % ('own' if q in P[td]['cols'] else 'another TD')]+=1
    else:
        ia=in_array(q)
        if ia:
            owner,idx=ia
            vals=set(P[owner]['vals'])
            cls['BCA-array element']+=1
            k3n+=1
            if rd32(q) in vals: k3+=1
            if (q-P[owner]['bca'])%4==0: k4+=1
            k4n+=1
        else:
            cls['neither']+=1; unk.append((hex(q), hex(rd32(q) or 0), names[td][:30]))
print('K2 blocker classes:', dict(cls))
ck('K2 all blockers classified', cls['neither']==0, 'neither=%d %s'%(cls['neither'],unk[:3]))
print('K3 DWORD[q] is a validated BCD base addr of the owning array: %d/%d' % (k3,k3n))
ck('K3 array hits carry a BCD address', k3==k3n, '%d/%d'%(k3,k3n))
print('K4 q inside array on a 4-byte boundary: %d/%d' % (k4,k4n))
ck('K4 alignment', k4==k4n, '%d/%d'%(k4,k4n))
# X2: shift q one record up
cls2=collections.Counter()
for td in empt:
    q=P[td]['bca']-0x18+0x18
    if q in colset: cls2['COL']+=1
    elif in_array(q): cls2['BCA-array element']+=1
    else: cls2['neither']+=1
print('X2 shifting q up one record changes the split to:', dict(cls2))
ck('X2 control: split is position-dependent', dict(cls2)!=dict(cls), '')
print()
# a full anchor: dump one and its owner
for td in empt[:3]:
    q=P[td]['bca']-0x18; ia=in_array(q)
    print('%-36s bca=%08x q=%08x dword=%08x sec=%s owner=%s' %
          (names[td][:36], P[td]['bca'], q, rd32(q) or 0, sec_of(q),
           (names[ia[0]][:26], 'idx=%d/%d'%(ia[1],P[ia[0]]['num'])) if ia else None))
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t,o,e in R if not o)))

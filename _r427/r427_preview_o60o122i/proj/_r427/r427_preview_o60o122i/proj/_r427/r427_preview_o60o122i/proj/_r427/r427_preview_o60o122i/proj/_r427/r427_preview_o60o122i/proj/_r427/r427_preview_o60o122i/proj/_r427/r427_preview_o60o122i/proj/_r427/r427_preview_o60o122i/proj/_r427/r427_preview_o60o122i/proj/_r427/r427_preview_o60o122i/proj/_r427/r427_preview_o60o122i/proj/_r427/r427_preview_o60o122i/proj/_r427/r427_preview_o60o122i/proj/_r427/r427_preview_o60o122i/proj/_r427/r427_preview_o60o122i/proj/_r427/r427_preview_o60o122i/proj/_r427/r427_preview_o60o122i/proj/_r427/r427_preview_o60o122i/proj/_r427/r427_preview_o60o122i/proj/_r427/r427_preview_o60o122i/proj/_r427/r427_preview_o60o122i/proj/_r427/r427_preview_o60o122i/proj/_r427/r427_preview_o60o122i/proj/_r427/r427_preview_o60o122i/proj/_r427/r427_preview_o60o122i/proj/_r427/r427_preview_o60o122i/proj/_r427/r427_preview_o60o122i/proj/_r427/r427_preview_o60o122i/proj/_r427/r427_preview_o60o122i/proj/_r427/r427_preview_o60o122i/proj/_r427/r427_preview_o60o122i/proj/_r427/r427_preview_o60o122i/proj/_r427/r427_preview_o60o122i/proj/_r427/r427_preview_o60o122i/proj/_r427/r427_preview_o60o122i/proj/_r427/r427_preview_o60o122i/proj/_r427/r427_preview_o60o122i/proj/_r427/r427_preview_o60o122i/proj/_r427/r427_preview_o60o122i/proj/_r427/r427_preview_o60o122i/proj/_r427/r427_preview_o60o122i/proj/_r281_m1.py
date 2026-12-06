# -*- coding: utf-8 -*-
"""R281 m1: 0x410580 / 0x410590 共享桩的宿主接口名判定。
可失败判据：若「视图 mdisp」与「CHD 内 BCD 声明序」之间存在可被判否的对应律，
则共享桩所属接口名由 RTTI 字节唯一决定；对偶反控：若 mdisp 与 BCD 序无对应律，
则命名只能取「同类同名回退」，必须记账为不可判。"""
import sys,struct,re,collections
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span
TIVFT=0x7f9594
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def nm(va):
    if va is None: return None
    n,o=sec_of(va)
    if o is None or o+0xd8>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT: return None
    if not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    if not n: return n
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
P=[]
def p(*a):
    s=' '.join(str(x) for x in a);print(s);P.append(s)
COLS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc); tdn=nm(td)
        if not tdn: continue
        COLS[c]=dict(td=td,name=core(tdn),mdisp=dw(c+4),chd=dw(c+0x10))
def runlen(vt,limit=4000):
    k=0
    while k<limit:
        v=dw(vt+4*k)
        if v is None or sec_of(v)[0]!='.text': break
        k+=1
    return k
VT={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for va in range(base+4,base+span-4,4):
        c=dw(va-4)
        if c in COLS and va not in VT and dw(va) is not None and sec_of(dw(va))[0]=='.text':
            VT[va]=c
p('Q0 COLs=%d VT=%d'%(len(COLS),len(VT)))
# CHD -> BCD list
CHDC={}
def chd_of(chd):
    if chd in CHDC: return CHDC[chd]
    n=dw(chd+8); arr=dw(chd+0xc); L=[]
    if arr is None or n is None or n>40: CHDC[chd]=None; return None
    for i in range(n):
        bcd=dw(arr+4*i)
        if bcd is None: CHDC[chd]=None; return None
        o=sec_of(bcd)[1]
        if o is None: CHDC[chd]=None; return None
        t,nd,md,pd,vd=struct.unpack_from('<IIiii',B,o)
        L.append((i,core(nm(t)),md,nd))
    CHDC[chd]=L; return L
# target views
tv=[(vt,c) for vt,c in VT.items() if COLS[c]['mdisp'] in (8,12)]
p('Q1 target (mdisp in {8,12}) vtable count=%d'%len(tv))
tgt_by_kind=collections.Counter()
for vt,c in tv:
    tgt_by_kind[(COLS[c]['mdisp'],dw(vt))]+=1
p('Q2 (mdisp,slot0 target) histogram:',dict(sorted(tgt_by_kind.items())))
# resolve names
res=[]   # (vt, class, mdisp, [names at that mdisp], nBCD, n_ties)
bad=[]
for vt,c in tv:
    chd=COLS[c]['chd']; L=chd_of(chd)
    if L is None: bad.append((vt,c,'noCHD')); continue
    M=COLS[c]['mdisp']
    cand=[(i,n) for i,n,md,nd in L if md==M]
    cand=[(i,n) for i,n in cand if n]
    if not cand: bad.append((vt,c,'noBCD@%d'%M)); continue
    res.append((vt,COLS[c]['name'],M,cand,[x[0] for x in cand],len(L)))
p('Q3 resolved=%d unresolved=%d'%(len(res),len(bad)))
if bad: p('   unresolved sample',[(hex(v),COLS[c]["name"],why) for v,c,why in bad[:10]])
# per (class-name-cluster, k) consistency
clu=collections.defaultdict(set)
for vt,cn,M,cand,ks,n in res:
    clu[cn].add(tuple(k for k,_ in cand))
p('Q4 distinct class names among target views=%d'%len(clu))
# group by candidate-position-tuple
posmap=collections.defaultdict(collections.Counter)
for vt,cn,M,cand,ks,n in res:
    for k,namen in cand:
        posmap[tuple(ks)][namen]+=1
p('Q5 position-tuple -> name histogram:')
for ks,cnt in sorted(posmap.items(), key=lambda x:-sum(x[1].values())):
    p('   ks=%s total=%d  %s'%(ks,sum(cnt.values()),dict(cnt.most_common(6))))
# tie statistics
tie=collections.Counter()
for vt,cn,M,cand,ks,n in res:
    tie[(M,len(cand))]+=1
p('Q6 (mdisp,#candidate BCD at that mdisp) histogram:',dict(sorted(tie.items())))
# ORDER LAW: BCD sequence mdisp non-decreasing?
ok=0; viol=[]; tot=0
for chd in set(COLS[c]['chd'] for c in COLS):
    L=chd_of(chd)
    if not L: continue
    tot+=1
    ms=[md for i,n,md,nd in L]
    if all(ms[i]<=ms[i+1] for i in range(len(ms)-1)): ok+=1
    else: viol.append((hex(chd),[core(n) for i,n,md,nd in L],ms))
p('Q7 ORDER LAW BCD seq mdisp non-decreasing: %d/%d'%(ok,tot))
p('   viol count=%d sample:'%len(viol))
for v in viol[:6]: p('   ',v)
open('_r281/m1.txt','w').write('\n'.join(P)+'\n')

# --- R281 m1b: per-mdisp name resolution (item 1 deliverable) ---
p('')
p('=== Q8 names per mdisp, per view ===')
bym=collections.defaultdict(collections.Counter)
det=[]
for vt,cn,M,cand,ks,n in res:
    for k,namen in cand:
        bym[M][namen]+=1
        det.append((vt,cn,M,namen,k,len(cand),dw(vt)))
for M in sorted(bym):
    p('mdisp=%-3d views=%d distinctNames=%d'%(M,sum(bym[M].values()),len(bym[M])))
    for n2,c2 in bym[M].most_common(40): p('    %-40s %d'%(n2,c2))
p('')
p('=== Q9 per-class pairing (class -> (mdisp8 name, mdisp12 name, targets)) ===')
byclass=collections.defaultdict(dict)
for vt,cn,M,namen,k,nt,t0 in det:
    byclass[cn][M]=(namen,hex(t0),k)
pair=collections.Counter()
for cn,d in sorted(byclass.items()):
    a=d.get(8); b=d.get(12)
    pair[(a[0] if a else None,b[0] if b else None)]+=1
p('pair histogram:')
for kk,c2 in pair.most_common(40): p('   %-70s %d'%(str(kk),c2))
p('')
p('=== Q10 the 3 self-implemented mdisp=8 views ===')
for cn,d in sorted(byclass.items()):
    a=d.get(8)
    if a and a[1] not in ('0x410580',):
        p('   %-40s mdisp8 target=%s slotpos=%s name=%s | mdisp12=%s'%(cn,a[1],a[2],a[0],d.get(12)))
p('')
p('=== Q11 i8/i9 stub pair: is IUnknown ever at mdisp 8 or 12? ===')
cntI=collections.Counter()
for vt,cn,M,cand,ks,n in res:
    for k,namen in cand:
        cntI[(M,namen.startswith('IUnknown'))]+=1
p(dict(cntI))
open('_r281/m1b.txt','w').write('\n'.join(P)+'\n')

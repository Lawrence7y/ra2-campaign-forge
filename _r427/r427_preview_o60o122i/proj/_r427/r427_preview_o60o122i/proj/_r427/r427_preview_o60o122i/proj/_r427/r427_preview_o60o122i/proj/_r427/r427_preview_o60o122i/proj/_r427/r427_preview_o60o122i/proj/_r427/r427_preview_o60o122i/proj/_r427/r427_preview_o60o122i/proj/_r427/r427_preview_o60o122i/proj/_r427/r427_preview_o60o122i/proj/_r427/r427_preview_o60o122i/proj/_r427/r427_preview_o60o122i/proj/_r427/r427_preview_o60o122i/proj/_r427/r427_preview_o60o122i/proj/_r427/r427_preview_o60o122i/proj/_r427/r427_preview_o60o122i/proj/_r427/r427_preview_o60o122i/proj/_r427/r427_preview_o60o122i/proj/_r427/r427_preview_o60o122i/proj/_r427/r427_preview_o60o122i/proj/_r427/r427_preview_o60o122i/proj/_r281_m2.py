# -*- coding: utf-8 -*-
"""R281 m2: 视图偏移 -> 接口名 的全局映射律。
可失败判据：(a) 同一类内同一 mdisp 的 BCD 候选唯一；(b) 同一 mdisp 在全镜像所有类里
映射到同一个名字。两条任一失败，则「mdisp 唯一命名视图」只得在类内成立，不得跨类推广。"""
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
CHDC={}
def chd_of(chd):
    if chd in CHDC: return CHDC[chd]
    n=dw(chd+8); arr=dw(chd+0xc)
    if arr is None or n is None or n>40: CHDC[chd]=None; return None
    L=[]
    for i in range(n):
        bcd=dw(arr+4*i)
        if bcd is None: CHDC[chd]=None; return None
        o=sec_of(bcd)[1]
        if o is None: CHDC[chd]=None; return None
        t,nd,md,pd,vd=struct.unpack_from('<IIiii',B,o)
        L.append((i,core(nm(t)),md))
    CHDC[chd]=L; return L
# all views
views=[]
for vt,c in VT.items():
    info=COLS[c]
    views.append((vt,c,info['name'],info['mdisp'],info['chd'],runlen(vt)))
p('Q1 views=%d primary(mdisp=0)=%d secondary=%d'%(len(views),
    sum(1 for v in views if v[3]==0),sum(1 for v in views if v[3]!=0)))
# per (class, mdisp) candidate count
amb=[]; unresolved=[]; resolved=[]
for vt,c,cn,M,chd,n in views:
    if M==0: continue
    L=chd_of(chd)
    if L is None: unresolved.append((vt,cn,M,'noCHD')); continue
    cand=[(i,nm2) for i,nm2,md in L if md==M and nm2]
    if not cand: unresolved.append((vt,cn,M,'noBCD@mdisp')); continue
    if len(cand)>1: amb.append((vt,cn,M,cand)); continue
    resolved.append((vt,cn,M,cand[0][1]))
p('Q2 secondary views resolved=%d ambiguous=%d unresolved=%d'%(len(resolved),len(amb),len(unresolved)))
for x in amb[:10]: p('   AMB %s %s mdisp=%d %s'%(hex(x[0]),x[1],x[2],x[3]))
for x in unresolved[:10]: p('   UNR %s %s mdisp=%d %s'%(hex(x[0]),x[1],x[2],x[3]))
# per-class uniqueness of mdisp
percls=collections.defaultdict(list)
for vt,c,cn,M,chd,n in views:
    percls[chd].append((M,vt,cn))
dup=[(k,v) for k,v in percls.items() if len({m for m,_,_ in v})!=len(v)]
p('Q3 classes with duplicate mdisp among their views: %d / %d'%(len(dup),len(percls)))
for k,v in dup[:5]: p('   ',hex(k),sorted((m,hex(cn)) for m,cn,_ in v))
# GLOBAL law: mdisp -> name
glob=collections.defaultdict(collections.Counter)
for vt,cn,M,name in resolved:
    glob[M][name]+=1
p('Q4 mdisp -> name map, distinct mdisp values=%d'%len(glob))
viol=0
for M in sorted(glob):
    tag='' if len(glob[M])==1 else '   <<< MULTI-NAME'
    if len(glob[M])>1: viol+=1
    p('   mdisp=%-6d views=%-4d %s%s'%(M,sum(glob[M].values()),
        dict(glob[M].most_common(6)),tag))
p('Q5 GLOBAL LAW (one mdisp -> one name): %d/%d mdisp values single-named'%(len(glob)-viol,len(glob)))
# per-class law already trivially true (1 candidate each) - report
p('Q6 per-class law (one mdisp -> one BCD entry): %d/%d'%(len(resolved),len(resolved)+len(amb)+len(unresolved)))
open('_r281/m2.txt','w').write('\n'.join(P)+'\n')

# -*- coding: utf-8 -*-
"""R280 m33: 全镜像虚函数唯一性普查。
可失败判据：一个函数地址若只出现在某一类某个非零偏移视图里（且不在该类主表），
则该虚函数「只存在于次视图」。给出计数、按 mdisp 分布、并列出最大样本。"""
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
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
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
P=[]
def p(*a):
    s=' '.join(str(x) for x in a);print(s);P.append(s)
occ=collections.defaultdict(list)   # target -> [(class,chd,mdisp,slot)]
tot=0
for vt,c in VT.items():
    n=runlen(vt)
    for i in range(n):
        t=dw(vt+4*i); occ[t].append((COLS[c]['name'],COLS[c]['chd'],COLS[c]['mdisp'],i)); tot+=1
p('Q0 total vtable slots',tot,'distinct targets',len(occ),'vtables',len(VT))
# per class: is a target present in the class primary (mdisp 0) view?
def in_primary(tgt,chd):
    return any(m==0 for _,c2,m,_ in occ[tgt] if c2==chd)
onlysec=[(t,v) for t,v in occ.items() if all(m!=0 for _,_,m,_ in v)]
p('Q1 targets that appear ONLY in non-zero-offset views:',len(onlysec))
hist=collections.Counter()
for t,v in onlysec:
    for _,_,m,_ in v: hist[m]+=1
p('Q2 their (mdisp) multiset',dict(sorted(hist.items())))
p('Q3 sample 15:')
for t,v in list(onlysec)[:15]:
    p('   %s in %s'%(hex(t),[(n,hex(c) if c else None,m,i) for n,c,m,i in v]))
# classes with onlysec functions
cls=collections.Counter()
for t,v in onlysec:
    for n,c,m,i in v: cls[n]+=1
p('Q4 classes holding view-only virtuals',len(cls),cls.most_common(10))
# shared across different classes (CHD differs)
cross=[(t,v) for t,v in occ.items() if len({c for _,c,_,_ in v})>1]
p('Q5 targets shared across >1 CHD (cross-class sharing):',len(cross))
cc=collections.Counter()
for t,v in cross:
    for n,c,m,i in v: cc[n]+=1
p('Q6 top cross-shared classes',cc.most_common(8))
open('_r280/census.txt','w').write('\n'.join(P)+'\n')

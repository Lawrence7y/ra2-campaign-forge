# -*- coding: utf-8 -*-
"""R279 m9: 多重继承虚表块的链式布局律。
m5/m7 在 AircraftClass 上看到：[n 槽][COL 指针][下一张表的槽...]。
本轮对全部 954 个类检验：一个类的多张虚表是否构成一条链（每张表末尾紧跟下一张的 COL），
链上 mdisp 是否严格递减，末表（主视图 mdisp=0）是否在链尾。纯数据段读取，不扫 .text。"""
import sys,struct,collections,re
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span
OUT=[]
def p(*a):
    s=' '.join(str(x) for x in a); print(s,flush=True); OUT.append(s)
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
TIVFT=0x7f9594
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
COLS={};VTS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: COLS[c]=dict(name=core(n),off=dw(c+4),td=td)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        q=dw(va-4)
        if q in COLS: VTS[va]=q
p('C0 COLs',len(COLS),'vtables',len(VTS),'names',len(set(c['name'] for c in COLS.values())))
def runlen(vt,limit=4000):
    n=0
    while n<limit:
        v=dw(vt+4*n)
        if v is None or sec_of(v)[0]!='.text': break
        n+=1
    return n
RL={vt:runlen(vt) for vt in VTS}
SUCC={}
for v in VTS:
    e=v+4*RL[v]
    if dw(e) in COLS and (e+4) in VTS and VTS[e+4]==dw(e): SUCC[v]=e+4
p('C1 vtables with a successor (block law holds):',len(SUCC),'/',len(VTS),
  '=%.2f%%'%(100.0*len(SUCC)/len(VTS)))
FAM=collections.defaultdict(list)
for vt,q in VTS.items(): FAM[COLS[q]['name']].append(vt)
multi={k:sorted(v) for k,v in FAM.items() if len(v)>1}
p('C2 classes',len(FAM),'classes with >1 view',len(multi),
  'family-size histogram',dict(sorted(collections.Counter(len(v) for v in FAM.values()).items())))
ok=0; bad=[]
for k,vts in multi.items():
    vts=sorted(vts)
    chainok=all(SUCC.get(vts[i])==vts[i+1] for i in range(len(vts)-1))
    md=[COLS[VTS[v]]['off'] for v in vts]
    dec=all(md[i]>md[i+1] for i in range(len(md)-1))
    if chainok and dec and md[-1]==0: ok+=1
    else: bad.append((k,[hex(x) for x in vts],md,chainok,dec))
p('C3 multi-view classes whose views form one chain with mdisp strictly descending ending at 0:',
  ok,'/',len(multi),'=%.2f%%'%(100.0*ok/len(multi)))
p('C4 violations (first 15: class, vtables, mdisps, chainok, descending):')
for x in bad[:15]: p('   ',x[0],x[1],x[2],x[3],x[4])
p('C5 violation count',len(bad))
sing=[v[0] for k,v in FAM.items() if len(v)==1]
p('C6 single-view classes',len(sing),'of which have successor',sum(1 for v in sing if v in SUCC))
roots=[v for v in VTS if v not in SUCC.values()]
def chainlen(v):
    n=1
    while v in SUCC: v=SUCC[v]; n+=1
    return n
cl=collections.Counter(chainlen(v) for v in roots)
p('C7 chain roots',len(roots),'chain length histogram over roots',dict(sorted(cl.items())))
p('C8 AircraftClass chain (vtable, mdisp, runlen):',
  [(hex(v),COLS[VTS[v]]['off'],RL[v]) for v in sorted(FAM['AircraftClass'])])
open('_r279/m9.txt','w').write('\n'.join(OUT)+'\n')

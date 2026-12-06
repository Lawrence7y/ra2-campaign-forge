# -*- coding: utf-8 -*-
"""R279 m6: 虚表槽数的**几何定界**律 —— 相邻两张虚表之间的字节间距必须等于
4*(槽数+1)，且被跨过的那个 dword 必须是指向下一张虚表 COL 的指针。
m5 在 AircraftClass 五视图上实测到这一形态（每张表末尾紧跟下一张表的 COL 指针），
本轮把它推广到全镜像 1214 张表并给出一致率与违例清单。
独立计数口径：run-length（连续 .text dword 直到首个非 .text），与几何口径交叉。"""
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
p('G0 COLs',len(COLS),'vtables',len(VTS),'names',len(set(c['name'] for c in COLS.values())))
def runlen(vt,limit=4000):
    n=0
    while n<limit:
        v=dw(vt+4*n)
        if v is None or sec_of(v)[0]!='.text': break
        n+=1
    return n
order=sorted(VTS)
RL={vt:runlen(vt) for vt in order}
p('G1 runlen total slots',sum(RL.values()),'min',min(RL.values()),'max',max(RL.values()))

# geometry: consecutive vtables in the same section
same=0; diff=0; ok=0; bad=[]
for a,b in zip(order,order[1:]):
    if sec_of(a)[0]!=sec_of(b)[0]: diff+=1; continue
    same+=1
    gap=b-a
    if gap<=0 or gap%4: bad.append((a,b,'gap',gap)); continue
    exp=(gap//4)-1
    if RL[a]==exp and dw(a+4*exp)==dw(b-4):
        ok+=1
    else:
        bad.append((a,b,'mismatch',(gap//4)-1,RL[a],dw(a+4*exp),dw(b-4)))
p('G2 same-section adjacent pairs',same,'cross-section',diff,'geometry+COLptr consistent',ok,
  '=%.2f%%'%(100.0*ok/same))
p('G3 violation list (first 20):')
for x in bad[:20]:
    p('   ',hex(x[0]),hex(x[1]) if len(x)>1 else '',x[2:])
# how many of the violations are because the pair is not a chain (there is other data between)
p('G4 total violations',len(bad))
# distribution of gap-implied vs runlen
cnt=collections.Counter()
for a,b in zip(order,order[1:]):
    if sec_of(a)[0]!=sec_of(b)[0]: continue
    cnt['runlen==gap/4-1' if RL[a]==(b-a)//4-1 else 'runlen!=gap/4-1']+=1
p('G5',dict(cnt))
# last vtable per section: runlen only
for sec in ('.rdata','.data'):
    last=[vt for vt in order if sec_of(vt)[0]==sec]
    if last: p('G6 last vtable in',sec,hex(last[-1]),'runlen',RL[last[-1]])
# independent: total slot dwords whose value is in .text, over all vtables
tot=sum(RL.values())
p('G7 total vfunc slots (runlen sum)',tot)
# cross-check with per-class family: sum slots per class name
FAM=collections.defaultdict(list)
for vt,q in VTS.items(): FAM[COLS[q]['name']].append(vt)
sl=collections.Counter()
for k,v in FAM.items(): sl[k]=sum(RL[x] for x in v)
p('G8 classes',len(FAM),'classes with 5 views and their slot sums (top5 by views):',
  [(k,len(v),sl[k]) for k,v in sorted(FAM.items(),key=lambda x:-len(x[1]))[:5]])
p('G8 AircraftClass views/slots:',[(hex(v),RL[v]) for v in sorted(FAM['AircraftClass'])])
open('_r279/m6.txt','w').write('\n'.join(OUT)+'\n')

# -*- coding: utf-8 -*-
"""R279 m12: 全镜像可失败判据 —— 次视图虚表里的「调整 this 的 thunk」立即数是否 == 该视图 COL 的 mdisp。
m11 在 AircraftClass 上定点看到：mdisp=1728 的视图 0x7e2250 槽 0..2 是
  81 6c 24 04 c0 06 00 00 = sub dword ptr [esp+4],0x6c0(1728) 紧接 e9/ret
mdisp=4 的视图 0x7e2288 槽 0..2 是 sub [esp+4],4。
判据（可失败）：对每张 mdisp != 0 的虚表，其槽里 thunk 形态条目的立即数必须 == 该表 mdisp；
违例必须逐个列出。反控：对每张 mdisp == 0 的主视图做同样统计（立即数不可能 ==0，应得 0 命中）。"""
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
p('X0 COLs',len(COLS),'vtables',len(VTS))
def runlen(vt,limit=4000):
    n=0
    while n<limit:
        v=dw(vt+4*n)
        if v is None or sec_of(v)[0]!='.text': break
        n+=1
    return n
def thunk(f):
    """returns (kind, imm) for this-adjusting thunk heads, else None"""
    nm,o=sec_of(f)
    if o is None: return None
    raw=B[o:o+12]
    if raw[0]==0x81 and raw[1]==0x6c and raw[2]==0x24:
        return ('sub[esp+%d],imm32'%raw[3], struct.unpack_from('<i',B,o+4)[0])
    if raw[0]==0x83 and raw[1]==0x6c and raw[2]==0x24:
        return ('sub[esp+%d],imm8'%raw[3], struct.unpack_from('<b',B,o+4)[0])
    if raw[0]==0x81 and raw[1]==0xe9: return ('sub ecx,imm32', struct.unpack_from('<i',B,o+2)[0])
    if raw[0]==0x83 and raw[1]==0xe9: return ('sub ecx,imm8', struct.unpack_from('<b',B,o+2)[0])
    if raw[0]==0x81 and raw[1]==0x6e and raw[2]==0x04: return ('sub [esi+4],imm32', struct.unpack_from('<i',B,o+3)[0])
    return None
prim=sec_=0
match=cnt_thunk=0
viol=[]; per=collections.Counter()
prim_hits=0
for v in sorted(VTS):
    col=VTS[v]; mdisp=COLS[col]['off']; n=runlen(v)
    iso = (mdisp==0)
    if iso: prim+=1
    else: sec_+=1
    th=[]
    for k in range(n):
        f=dw(v+4*k)
        t=thunk(f) if f else None
        if t: th.append((k,f,t))
    if not iso:
        cnt_thunk+=len(th)
        okc=sum(1 for k,f,t in th if t[1]==mdisp)
        match+=okc
        per[(mdisp,len(th),okc)]+=1
        for k,f,t in th:
            if t[1]!=mdisp: viol.append((hex(v),mdisp,k,hex(f),t))
    else:
        prim_hits+=sum(1 for k,f,t in th if t[1]==0)
p('X1 vtables: primary(mdisp=0)',prim,'secondary(mdisp!=0)',sec_)
p('X2 thunk-form slot entries found in secondary vtables:',cnt_thunk,
  ', of which imm == the table mdisp:',match,
  ('=%.2f%%'%(100.0*match/cnt_thunk) if cnt_thunk else ''))
p('X3 per-(mdisp,thunks,matches) histogram:',dict(sorted(per.items())))
p('X4 violations (secondary table, its mdisp, slot, target, thunk form):',len(viol))
for x in viol[:25]: p('   ',x)
p('X5 control: primary tables (mdisp=0) with a thunk entry whose imm==0:',prim_hits)
# count thunks in primary tables at all
pcnt=0
for v in sorted(VTS):
    if COLS[VTS[v]]['off']!=0: continue
    n=runlen(v)
    for k in range(n):
        f=dw(v+4*k)
        if f and thunk(f): pcnt+=1
p('X5b thunk-form entries in primary tables (any imm):',pcnt)
# how many secondary vtables have ZERO thunks
noth=sum(1 for v in sorted(VTS) if COLS[VTS[v]]['off']!=0 and not any(thunk(dw(v+4*k)) for k in range(runlen(v)) if dw(v+4*k)))
p('X6 secondary vtables with no thunk at all:',noth,'of',sec_)
open('_r279/m12.txt','w').write('\n'.join(OUT)+'\n')

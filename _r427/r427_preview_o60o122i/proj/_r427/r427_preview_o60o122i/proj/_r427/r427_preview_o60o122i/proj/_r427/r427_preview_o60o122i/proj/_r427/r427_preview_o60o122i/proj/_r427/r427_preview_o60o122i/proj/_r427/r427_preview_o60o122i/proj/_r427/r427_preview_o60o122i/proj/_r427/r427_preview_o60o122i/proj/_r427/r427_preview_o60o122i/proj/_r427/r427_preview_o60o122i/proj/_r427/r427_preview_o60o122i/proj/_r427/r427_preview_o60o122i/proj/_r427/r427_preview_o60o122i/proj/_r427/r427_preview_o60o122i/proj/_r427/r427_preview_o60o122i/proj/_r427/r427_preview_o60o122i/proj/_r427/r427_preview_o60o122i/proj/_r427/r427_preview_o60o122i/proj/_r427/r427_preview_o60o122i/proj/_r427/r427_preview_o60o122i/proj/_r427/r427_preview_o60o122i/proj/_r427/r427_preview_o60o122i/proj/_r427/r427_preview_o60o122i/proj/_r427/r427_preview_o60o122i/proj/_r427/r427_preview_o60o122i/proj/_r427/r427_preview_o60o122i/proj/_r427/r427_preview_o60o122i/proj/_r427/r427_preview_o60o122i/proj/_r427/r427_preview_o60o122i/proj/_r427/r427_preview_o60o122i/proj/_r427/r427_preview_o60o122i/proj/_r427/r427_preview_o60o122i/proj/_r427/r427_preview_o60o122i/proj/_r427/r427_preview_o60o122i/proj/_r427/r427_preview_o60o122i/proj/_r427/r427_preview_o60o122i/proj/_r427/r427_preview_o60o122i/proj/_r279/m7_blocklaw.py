# -*- coding: utf-8 -*-
"""R279 m7: 虚表块布局律 —— [n 个槽][1 个 dword = 下一张虚表的 COL 指针]。
m5/m6 在 AircraftClass 五视图上看到该形态，本轮对全镜像 1214 张逐一检验：
对每张虚表 v，取 n=runlen(v)（连续 .text dword 长度），检查 p=v+4n 处
 (i) dword[p] 是已知 COL，(ii) dword[p+4] 是已知虚表 ⇒ 块结束位置与下一张表精确相接。
再与「相邻虚表几何间距」口径交叉，并列出不满足者及其形态。
最后把 m5 的 AircraftClass 双口径槽数与 R276 记载逐项对表。"""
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
p('L0 COLs',len(COLS),'vtables',len(VTS))
def runlen(vt,limit=4000):
    n=0
    while n<limit:
        v=dw(vt+4*n)
        if v is None or sec_of(v)[0]!='.text': break
        n+=1
    return n
RL={vt:runlen(vt) for vt in VTS}
ok=chain=0; bad=[]
for v in sorted(VTS):
    n=RL[v]; e=v+4*n
    d=dw(e)
    cond1 = d in COLS
    cond2 = (e+4) in VTS          # 下一张虚表恰好紧接在该 COL 之后（地址关系，不是内容）
    cond3 = cond2 and VTS[e+4]==d  # 且该 COL 正是下一张虚表的 COL
    if cond1: ok+=1
    if cond1 and cond2 and cond3: chain+=1
    else: bad.append((v,n,e,d,dw(e+4),cond1,cond2,cond3))
p('L1 dword right after the last .text slot is a known COL:',ok,'/',len(VTS),'=%.2f%%'%(100.0*ok/len(VTS)))
p('L2 ... and that COL is exactly the COL of the vtable starting right after it (full chain):',
  chain,'/',len(VTS),'=%.2f%%'%(100.0*chain/len(VTS)))
p('L3 failures',len(bad),'(first 20: v, n, e, dword[e], dword[e+4], isCOL, isVT, colMatch)')
for x in bad[:20]:
    p('   ',hex(x[0]),x[1],hex(x[2]),
      hex(x[3]) if x[3] is not None else None,
      hex(x[4]) if x[4] is not None else None,x[5],x[6],x[7])
# how many failures are because the block ends in the raw-backed tail of .data
tail=sum(1 for x in bad if sec_of(x[2])[1] is None)
p('L4 failures whose block-end offset is NOT raw-backed (.data virtual tail):',tail)
# slot-count totals both ways
p('L5 total slots (runlen) %d ; total slots (geometry: next vtable -4 - v)/4 where chain ok'%sum(RL.values()))
geo=0
for v in sorted(VTS):
    n=RL[v]; e=v+4*n
    if dw(e) in COLS and (e+4) in VTS and VTS[e+4]==dw(e):
        geo+=n
p('L5 geometry-consistent slot sum',geo)
# AircraftClass cross-check
FAM=collections.defaultdict(list)
for vt,q in VTS.items(): FAM[COLS[q]['name']].append(vt)
p('L6 AircraftClass vtables with mdisp/runlen:')
for v in sorted(FAM['AircraftClass']):
    col=VTS[v]
    p('   ',hex(v),'mdisp',COLS[col]['off'],'runlen',RL[v],'trailingCOL',hex(dw(v+4*RL[v])) if dw(v+4*RL[v]) else None)
# R276 recorded 341/9/1/1/6 for 0x7e22a4/0x7e2288/0x7e2280/0x7e2278/0x7e2250
rec=[0x7e22a4,0x7e2288,0x7e2280,0x7e2278,0x7e2250]
p('L7 recorded(R276) 341/9/1/1/6 vs measured runlen',[RL[v] for v in rec])
p('L7 byte proof for 0x7e2288 (expect 6 slots then COL 0x7fb4c0):')
o=sec_of(0x7e2288)[1]; p('   ',B[o:o+40].hex(' '))
p('L7 byte proof for 0x7e2250 (expect 9 slots then COL 0x7fb328):')
o=sec_of(0x7e2250)[1]; p('   ',B[o:o+48].hex(' '))
# alternative counting that would produce 6 for 0x7e2250: stop at first dword NOT in .text OR first COL
alt=[]
for v in rec:
    n=0
    while n<4000:
        x=dw(v+4*n)
        if x is None or sec_of(x)[0]!='.text' or x in COLS: break
        n+=1
    alt.append(n)
p('L8 alternative count (stop also at a dword that is a COL):',alt)
open('_r279/m7.txt','w').write('\n'.join(OUT)+'\n')

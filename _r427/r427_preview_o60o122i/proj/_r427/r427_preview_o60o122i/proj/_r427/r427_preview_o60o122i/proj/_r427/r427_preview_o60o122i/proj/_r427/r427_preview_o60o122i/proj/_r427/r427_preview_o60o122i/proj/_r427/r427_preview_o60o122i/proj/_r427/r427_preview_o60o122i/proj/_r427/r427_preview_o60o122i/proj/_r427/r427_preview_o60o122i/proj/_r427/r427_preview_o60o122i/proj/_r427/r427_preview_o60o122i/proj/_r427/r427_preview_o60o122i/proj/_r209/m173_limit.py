# -*- coding: utf-8 -*-
"""R209-s16 m173（主会话复算）：用「已知函数入口集」作上界重算三族，消除 resync 起点污染
入口集 = 全部 vtable 槽函数 ∪ E8/E9 直接目标（不需线性扫，无 resync 依赖）
口径：
  A_hist = 解到第一条 ret/int3/jmp 即停（历史口径）
  B_slot = 解到第一条 ret 之后继续，直到遇到下一个已知入口地址或 0x90 填充或 0xCC 为止
"""
import sys,struct,json,collections,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
RAW=P.RAW; r2o=P.r2o; dw=P.dw
MD=Cs(CS_ARCH_X86,CS_MODE_32); MD.detail=True
T=P.B['.text']; TLO,THI,TRO,TRS=T['lo'],T['hi_file'],T['rawptr'],T['rawsize']
RLO=P.B['.rdata']['lo']; RHI=P.B['.rdata']['hi_file']
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s | %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s | %s'%(n,d))
def named(td,m=256):
    o=P.r2o(td+8)
    if o is None: return None
    e=RAW.find(b'\0',o,o+m)
    return None if e<0 else RAW[o:e].decode('latin1')
ro=P.B['.rdata']['rawptr']; rend=ro+P.B['.rdata']['rawsize']
vals=struct.unpack_from('<%dI'%((rend-ro)//4),RAW,ro)
cols={}
for v in vals:
    if not (RLO<=v<RHI-24): continue
    td=dw(v+12); cd=dw(v+16)
    if not td or not cd: continue
    if P.where(td) not in ('.data','.rdata') or P.where(cd)!='.rdata': continue
    nm=named(td)
    if nm and nm[:3] in ('.?A','.?V','.?U'): cols[v]=nm
vtpos=[RLO+idx*4 for idx,v in enumerate(vals) if v in cols]
SLOT={}
ALLSLOT=set()
for p in vtpos:
    vt=p+4; sl=[]; q=vt
    while q<RHI-4:
        f=dw(q)
        if f is None or f in cols: break
        if TLO<=f<THI: sl.append(f); q+=4
        elif f==0: q+=4
        else: break
        if len(sl)>400: break
    SLOT[vt]=sl; ALLSLOT.update(sl)
KEEP=[vt for vt in SLOT if SLOT[vt]]
slot0={}
for vt in KEEP: slot0.setdefault(SLOT[vt][0],[]).append(vt)
# E8/E9 直接目标
TGT=set()
for off in range(TRO,TRO+TRS-5):
    b=RAW[off]
    if b==0xe8 or b==0xe9:
        rel=struct.unpack_from('<i',RAW,off+1)[0]
        t=TLO+(off-TRO)+5+rel
        if TLO<=t<THI: TGT.add(t)
ENTRY=sorted(set(ALLSLOT)|TGT)
print('槽函数唯一=%d E8/E9 目标=%d 入口集=%d'%(len(ALLSLOT),len(TGT),len(ENTRY)))
ck('G1. RTTI 复现 COL=1214 / 非空 vtable=1214 / slot0 唯一=891 / 全槽函数唯一=6692',
   len(cols)==1214 and len(KEEP)==1214 and len(slot0)==891 and len(ALLSLOT)==6692,
   '%d/%d/%d/%d'%(len(cols),len(KEEP),len(slot0),len(ALLSLOT)))
def lim(a):
    k=bisect.bisect_right(ENTRY,a)
    return ENTRY[k] if k<len(ENTRY) else THI
def body_A(f,cap=600):
    o=r2o(f); out=[]
    for i in MD.disasm(RAW[o:o+64*cap],f):
        out.append(i)
        if i.mnemonic.startswith('ret') or i.mnemonic=='int3' or i.mnemonic=='jmp': break
    return out
def body_B(f,cap=900):
    o=r2o(f); L=lim(f)
    keep=[]
    for i in MD.disasm(RAW[o:o+8*cap],f,count=cap):
        if i.address>=L: break
        if i.bytes==b'\x90' and i.address>f: break
        if i.mnemonic=='int3' and i.address>f: break
        keep.append(i)
    terms=[k for k,i in enumerate(keep) if i.mnemonic.startswith('ret') or i.mnemonic=='jmp' or i.mnemonic=='int3']
    if not terms: return keep,False
    end=keep[terms[-1]].address+keep[terms[-1]].size
    return [i for i in keep if i.address<end], len(keep)>=cap
def tail(b):
    if not b: return 'undecoded'
    m=b[-1].mnemonic; o=b[-1].op_str.strip()
    if m=='jmp': return 'J'
    if m.startswith('ret'):
        if o=='0xc': return 'Q'
        if o in ('','4','8'): return 'D'
        return 'R'+o
    return 'X'+m
def hr(b):
    s=set()
    for i in b:
        for op in i.operands:
            if op.type==X86_OP_IMM and (op.imm&0xffffffff) in (0x80004002,0x80004003): s.add(op.imm&0xffffffff)
    return s
def vtr(b):
    n=0
    for i in b:
        if i.mnemonic!='mov' or len(i.operands)!=2: continue
        d,s=i.operands
        if d.type==X86_OP_MEM and d.mem.base!=0 and d.mem.index==0 and s.type==X86_OP_IMM and RLO<=s.imm<RHI: n+=1
    return n
res={}; flips=[]; trunc=[]
for f in sorted(slot0):
    A=body_A(f); B,tr=body_B(f)
    if tr: trunc.append(f)
    ra,rb=tail(A),tail(B); ha,hb=hr(A),hr(B); va,vb=vtr(A),vtr(B)
    res[f]=(ra,rb,len(A),len(B),(A[-1].address+A[-1].size-f) if A else 0,(B[-1].address+B[-1].size-f) if B else 0,sorted(ha),sorted(hb),va,vb)
    if ha!=hb or va!=vb or ra!=rb: flips.append(f)
cA=collections.Counter(v[0] for v in res.values()); cB=collections.Counter(v[1] for v in res.values())
def g(c,ch): return sum(v for k,v in c.items() if k.startswith(ch))
print('\n=== slot0 唯一 %d ==='%len(res))
print('A_hist : D=%d Q=%d J=%d 其他=%s'%(g(cA,'D'),cA.get('Q',0),cA.get('J',0),{k:v for k,v in cA.items() if k[0] not in 'DQJ'}))
print('B_lim  : D=%d Q=%d J=%d 其他=%s'%(g(cB,'D'),cB.get('Q',0),cB.get('J',0),{k:v for k,v in cB.items() if k[0] not in 'DQJ'}))
ck('G2. A_hist 精确复现 764/94/33', g(cA,'D')==764 and cA.get('Q',0)==94 and cA.get('J',0)==33, '%d/%d/%d'%(g(cA,'D'),cA.get('Q',0),cA.get('J',0)))
ck('G3. B_lim 相对 A_hist 的族归属变化数 = %d'%len(flips), True, 'flips=%d trunc=%d'%(len(flips),len(trunc)))
QA=[f for f,v in res.items() if v[0]=='Q']; QB=[f for f,v in res.items() if v[1]=='Q']
print('Q 族 A=%d hr=%d vtr=%d | B=%d hr=%d vtr=%d'%(len(QA),sum(1 for f in QA if res[f][6]),sum(1 for f in QA if res[f][8]),
      len(QB),sum(1 for f in QB if res[f][7]),sum(1 for f in QB if res[f][9])))
print('D 族 A=%d vtr=%d | B=%d vtr=%d'%(g(cA,'D'),sum(1 for v in res.values() if v[0]=='D' and v[8]),
      g(cB,'D'),sum(1 for v in res.values() if v[1]=='D' and v[9])))
# 73B 峰值检验
n73=[f for f,v in res.items() if v[4]==73]
n73_had_hr=[f for f in n73 if res[f][6]]
n73_flip=[f for f in n73 if f in flips]
print('\nA 口径体长恰 73 B 的 slot0 数=%d ；其中 B 口径族变/常量变=%d ；B 口径仍 73 B 的=%d'%(
   len(n73),len(n73_flip),sum(1 for f in n73 if res[f][5]==73)))
len_hist=collections.Counter(v[4] for v in res.values())
print('A 口径体长 Top5=%s'%len_hist.most_common(5))
lenB=collections.Counter(v[5] for v in res.values())
print('B 口径体长 Top5=%s'%lenB.most_common(5))
for f in flips[:12]:
    v=res[f]; print('  %08x A:%s/%dB hr=%s vtr=%d | B:%s/%dB hr=%s vtr=%d'%(f,v[0],v[4],[hex(x) for x in v[6]],v[8],v[1],v[5],[hex(x) for x in v[7]],v[9]))
json.dump({'cols':len(cols),'vtables':len(KEEP),'slot0':len(slot0),'allslot':len(ALLSLOT),'entry':len(ENTRY),
 'A':dict(cA),'B':dict(cB),'flip_n':len(flips),'flips':[hex(x) for x in flips],'trunc_n':len(trunc),
 'Q_A':len(QA),'Q_A_hr':sum(1 for f in QA if res[f][6]),'Q_B':len(QB),'Q_B_hr':sum(1 for f in QB if res[f][7]),
 'D_A_vtr':sum(1 for v in res.values() if v[0]=='D' and v[8]),'D_B_vtr':sum(1 for v in res.values() if v[1]=='D' and v[9]),
 'n73':len(n73),'n73_flip':len(n73_flip),'n73_B_still73':sum(1 for f in n73 if res[f][5]==73),
 'lenA_top':len_hist.most_common(8),'lenB_top':lenB.most_common(8),
 'detail':{('%08x'%f):res[f] for f in res},'PASS':PASS,'FAIL':FAIL,'log':LOG},
 open('_r209/m173.json','w'),indent=1,ensure_ascii=False)
print('\n'.join(LOG)); print('PASS=%d FAIL=%d'%(PASS,FAIL))

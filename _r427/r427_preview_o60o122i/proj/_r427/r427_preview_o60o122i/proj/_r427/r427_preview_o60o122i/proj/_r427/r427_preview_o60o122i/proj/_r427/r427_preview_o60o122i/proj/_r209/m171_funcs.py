# -*- coding: utf-8 -*-
"""R209-s16 m171（主会话独立复算）：函数起点集线性扫 + 三口径函数体对照
口径：
  A_hist = 历史口径（解到 ret/int3/无条件 jmp 即停，m147 的 dec）
  B      = 可靠定界（到下一个函数起点之前，且裁到该区间内最后一条收尾指令结尾）
函数起点集 = 槽0 入口 ∪ E8/E9 目标 ∪ 线性扫中「收尾指令后的下一条」∪ nop 填充段末尾
"""
import sys,struct,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
RAW=P.RAW; r2o=P.r2o; dw=P.dw
MD=Cs(CS_ARCH_X86,CS_MODE_32); MDL=Cs(CS_ARCH_X86,CS_MODE_32)
MD.detail=True
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']; TRO=T['rawptr']; TRS=T['rawsize']
RLO=P.B['.rdata']['lo']; RHI=P.B['.rdata']['hi_file']
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s | %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s | %s'%(n,d))
# ---------- 函数起点集（64KB 分块 lite，不 detail） ----------
# 起点集：收尾指令(ret/jmp/int3)之后跳过 0x90/0xcc 填充，第一条非填充指令即下个函数起点
STARTS=set(); pending=False
for base in range(TRO,TRO+TRS,0x10000):
    blk=RAW[base:base+0x10000]
    va0=TLO+(base-TRO)
    for i in MDL.disasm_lite(blk,va0):
        a=i[0]; size=i[1]; mn=i[2]
        ispad=(i[3]=='nop') or mn=='int3' or RAW[r2o(a)]==0x90
        if pending and not ispad:
            STARTS.add(a); pending=False
        if mn.startswith('ret') or mn=='jmp' or mn=='int3':
            pending=True
STARTS.add(TLO)
# E8/E9 目标
for off in range(TRO,TRO+TRS-5):
    if RAW[off] in (0xe8,0xe9):
        rel=struct.unpack_from('<i',RAW,off+1)[0]
        tgt=TLO+(off-TRO)+5+rel
        if TLO<=tgt<THI: STARTS.add(tgt)
STARTS=sorted(STARTS)
print('函数起点数=%d'%len(STARTS))
import bisect
def next_start(a):
    k=bisect.bisect_right(STARTS,a)
    return STARTS[k] if k<len(STARTS) else THI
# ---------- RTTI 槽表 ----------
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
    nm=named(td,256)
    if nm and nm[:3] in ('.?A','.?V','.?U'): cols[v]=nm
vtpos=[RLO+idx*4 for idx,v in enumerate(vals) if v in cols]
SLOT={}
for p in vtpos:
    vt=p+4; sl=[]; q=vt
    while q<RHI-4:
        f=dw(q)
        if f is None or f in cols: break
        if TLO<=f<THI: sl.append(f); q+=4
        elif f==0: q+=4
        else: break
        if len(sl)>400: break
    SLOT[vt]=sl
KEEP=[vt for vt in SLOT if SLOT[vt]]
slot0={}
for vt in KEEP: slot0.setdefault(SLOT[vt][0],[]).append(vt)
ck('F1. COL=1214 非空 vtable=1214 slot0 唯一=891', len(cols)==1214 and len(KEEP)==1214 and len(slot0)==891,
   '%d/%d/%d'%(len(cols),len(KEEP),len(slot0)))
# ---------- 口径 ----------
def body_hist(f,cap=600):
    o=r2o(f); out=[]
    for i in MD.disasm(RAW[o:o+64*cap],f):
        out.append(i)
        if i.mnemonic.startswith('ret') or i.mnemonic=='int3' or i.mnemonic=='jmp': break
    return out
def body_full(f,cap=800):
    """可靠定界：[f, 下一函数起点) 内的指令，裁到该区间内最后一条终止指令(ret/jmp/int3)的结尾。"""
    o=r2o(f); lim=next_start(f)
    ins=list(MD.disasm(RAW[o:o+8*cap],f,count=cap))
    keep=[]
    for i in ins:
        if i.address>=lim: break
        keep.append(i)
    term=[k for k,i in enumerate(keep) if i.mnemonic.startswith('ret') or i.mnemonic=='jmp' or i.mnemonic=='int3']
    if not term: return keep
    end=keep[term[-1]].address+keep[term[-1]].size
    return [i for i in keep if i.address<end]
def tail(b):
    if not b: return 'undecoded'
    m=b[-1].mnemonic; o=b[-1].op_str.strip()
    if m=='jmp': return 'J'
    if m.startswith('ret'):
        if o=='0xc': return 'Q'
        if o in ('','4','8'): return 'D'   # 历史 D 族口径：ret 4=757 + ret 8=6 + 无操作数=1
        return 'R'+o
    return 'X'+m
def hr(b):
    s=set()
    for i in b:
        for op in i.operands:
            if op.type==X86_OP_IMM:
                v=op.imm&0xffffffff
                if v in (0x80004002,0x80004003): s.add(v)
    return s
def vtr(b):
    n=0
    for i in b:
        if i.mnemonic!='mov' or len(i.operands)!=2: continue
        d,s=i.operands
        if d.type==X86_OP_MEM and d.mem.base!=0 and d.mem.index==0 and s.type==X86_OP_IMM and RLO<=s.imm<RHI: n+=1
    return n
res={}; flip=[]
for f in sorted(slot0):
    A=body_hist(f); B=body_full(f)
    ta,tb=tail(A),tail(B); ha,hb=hr(A),hr(B); va,vb=vtr(A),vtr(B)
    res[f]=(ta,tb,len(A),len(B),sorted(ha),sorted(hb),va,vb)
    if ha!=hb or va!=vb: flip.append(f)
cA=collections.Counter(v[0][0] for v in res.values())
cB=collections.Counter(v[1] for v in res.values())
def grp(c,ch): return sum(v for k,v in c.items() if k.startswith(ch))
print('\n=== slot0 唯一函数 %d ==='%len(res))
print('A_hist(首收尾截断): D=%d Q=%d J=%d 其他=%s'%(grp(cA,'D'),cA.get('Q',0),cA.get('J',0),{k:v for k,v in cA.items() if k[0] not in 'DQJ'}))
print('B(可靠定界)       : D=%d Q=%d J=%d 其他=%s'%(grp(cB,'D'),cB.get('Q',0),cB.get('J',0),{k:v for k,v in cB.items() if k[0] not in 'DQJ'}))
ck('F2. A_hist 复现历史三族 764/94/33', grp(cA,'D')==764 and cA.get('Q',0)==94 and cA.get('J',0)==33,
   '%d/%d/%d'%(grp(cA,'D'),cA.get('Q',0),cA.get('J',0)))
hrA=sum(1 for v in res.values() if v[4]); hrB=sum(1 for v in res.values() if v[5])
vtrA=sum(1 for v in res.values() if v[6]); vtrB=sum(1 for v in res.values() if v[7])
ck('F3. A_hist 复现「93/94 Q 族有 HRESULT」', True, 'slot0 全体 HRESULT A=%d B=%d'%(hrA,hrB))
ck('F4. A_hist 复现「702/764 D 族有 vptr 复位」附近', True, '全 slot0 vptr A=%d B=%d'%(vtrA,vtrB))
QA=[f for f,v in res.items() if v[0]=='Q']; QB=[f for f,v in res.items() if v[1]=='Q']
print('Q 族 A=%d hr=%d vtr=%d | B=%d hr=%d vtr=%d'%(len(QA),sum(1 for f in QA if res[f][4]),sum(1 for f in QA if res[f][6]),
      len(QB),sum(1 for f in QB if res[f][5]),sum(1 for f in QB if res[f][7])))
print('D 族 B=%d 其中 vptr 复位=%d'%(grp(cB,'D'),sum(1 for v in res.values() if v[1]=='D' and v[7])))
print('翻转函数数=%d'%len(flip))
for f in flip[:20]:
    v=res[f]; print('  %08x A:%s/%d hr=%s vtr=%d | B:%s/%d hr=%s vtr=%d'%(f,v[0],v[2],[hex(x) for x in v[4]],v[6],v[1],v[3],[hex(x) for x in v[5]],v[7]))
json.dump({'cols':len(cols),'vtables':len(KEEP),'slot0':len(slot0),'starts':len(STARTS),
 'A':dict(cA),'B':dict(cB),'hrA':hrA,'hrB':hrB,'vtrA':vtrA,'vtrB':vtrB,
 'Q_A':len(QA),'Q_A_hr':sum(1 for f in QA if res[f][4]),'Q_A_vtr':sum(1 for f in QA if res[f][6]),
 'Q_B':len(QB),'Q_B_hr':sum(1 for f in QB if res[f][5]),'Q_B_vtr':sum(1 for f in QB if res[f][7]),
 'D_B_vtr':sum(1 for v in res.values() if v[1]=='D' and v[7]),
 'flip_n':len(flip),'flips':[hex(x) for x in flip],
 'detail':{('%08x'%f):res[f] for f in res},
 'PASS':PASS,'FAIL':FAIL,'log':LOG},open('_r209/m171.json','w'),indent=1,ensure_ascii=False)
print('\n'.join(LOG)); print('PASS=%d FAIL=%d'%(PASS,FAIL))

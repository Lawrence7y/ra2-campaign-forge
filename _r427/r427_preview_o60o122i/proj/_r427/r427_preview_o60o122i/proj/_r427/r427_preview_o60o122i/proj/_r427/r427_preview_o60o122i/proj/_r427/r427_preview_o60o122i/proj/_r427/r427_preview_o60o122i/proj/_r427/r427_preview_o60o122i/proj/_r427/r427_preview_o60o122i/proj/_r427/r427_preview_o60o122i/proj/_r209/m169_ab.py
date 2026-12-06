# -*- coding: utf-8 -*-
"""R209-s16 m169（主会话独立复算）：首 ret 截断(A) vs 可靠定界(B) 全族口径对照"""
import sys,struct,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
RAW=P.RAW; r2o=P.r2o; dw=P.dw
MD=Cs(CS_ARCH_X86,CS_MODE_32); MD.detail=True
RLO=P.B['.rdata']['lo']; RHI=P.B['.rdata']['hi_file']
TLO=P.B['.text']['lo']; THI=P.B['.text']['hi_file']
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s | %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s | %s'%(n,d))
def named(td,m):
    # 注意：VC6 的 type descriptor 名字串可落在 .data 虚拟范围内（0x812000..0xb79be4），
    # 也在磁盘 raw 范围内（.data rawsize 0x6c000 -> 到 0x87e000），因此不能用 RLO/RHI 限段。
    o=P.r2o(td+8)
    if o is None: return None
    e=RAW.find(b'\0',o,o+m)
    return None if e<0 else RAW[o:e].decode('latin1')
ro=P.B['.rdata']['rawptr']; rend=ro+P.B['.rdata']['rawsize']
vals=struct.unpack_from('<%dI'%((rend-ro)//4),RAW,ro)
cols={}   # key = COL 结构体自身 VA（= .rdata 中那个 dword 的值），value = 类名
for idx,v in enumerate(vals):
    if not (RLO<=v<RHI-24): continue
    td=dw(v+12); cd=dw(v+16)
    if not td or not cd: continue
    if P.where(td) not in ('.data','.rdata') or P.where(cd)!='.rdata': continue
    nm=named(td,256)
    if nm and nm[:3] in ('.?A','.?V','.?U'): cols[v]=nm
ck('A1. COL 数（cstr 窗口 256）=1214', len(cols)==1214, '%d'%len(cols))
window={}
for m in (64,96,120,128,160,256):
    n=0
    for idx,v in enumerate(vals):
        va=RLO+idx*4
        if not (RLO<=v<RHI-24): continue
        td=dw(v+12); cd=dw(v+16)
        if not td or not cd: continue
        if P.where(td) not in ('.data','.rdata') or P.where(cd)!='.rdata': continue
        nm=named(td,m)
        if nm and nm[:3] in ('.?A','.?V','.?U'): n+=1
    window[m]=n
print('口径依赖：cstr 窗口长度 -> COL 数 =',window)
ck('A2. 窗口 120 与 256 的 COL 数不同（口径依赖量）', window[120]!=window[256], str(window))
# vtable 位置 = .rdata 中值等于某个 COL 地址的对齐 dword（cols 的键就是 COL 地址）
vtpos=[RLO+idx*4 for idx,v in enumerate(vals) if v in cols]
if not vtpos: raise SystemExit('FATAL 0 vtable')
print('vtable 位置数=%d  COL 数=%d'%(len(vtpos),len(cols)))
SLOT={}
for p in vtpos:
    vt=p+4; sl=[]; q=vt
    while q<RHI-4:
        f=dw(q)
        if f is None: break
        if f in cols: break
        if TLO<=f<THI: sl.append(f); q+=4
        elif f==0: q+=4
        else: break
        if len(sl)>400: break
    SLOT[vt]=sl
KEEP=[vt for vt in SLOT if SLOT[vt]]
slot0={}
for vt in KEEP: slot0.setdefault(SLOT[vt][0],[]).append(vt)
print('非空 vtable=%d  slot0 唯一函数=%d'%(len(KEEP),len(slot0)))
ENTRY=set(slot0)
NWIN=600
def body_A(f):
    o=r2o(f); out=[]
    if o is None: return out
    for i in MD.disasm(RAW[o:o+64*NWIN],f):
        out.append(i)
        if i.mnemonic.startswith('ret'): break
    return out
def body_B(f):
    o=r2o(f)
    if o is None: return [],True
    ins=list(MD.disasm(RAW[o:o+64*NWIN],f,count=NWIN))
    if not ins: return [],True
    trunc = len(ins)>=NWIN
    keep=[]
    for k,i in enumerate(ins):
        if i.bytes==b'\x90' or i.mnemonic=='int3': break
        if k>0 and i.address in ENTRY and i.address!=f: break
        keep.append(i)
    lastret=None
    for k,i in enumerate(keep):
        if i.mnemonic.startswith('ret'): lastret=k
    if lastret is None: return keep,trunc
    end=keep[lastret].address+keep[lastret].size
    return [i for i in keep if i.address<end],trunc
def tail(b):
    if not b: return 'undecoded'
    m=b[-1].mnemonic; o=b[-1].op_str.strip()
    if m=='jmp': return 'J'
    if m.startswith('ret'):
        if o=='0xc': return 'Q'
        if o in ('4','8',''): return 'D'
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
res={}; flip=[]; trunc_n=0
for f in sorted(slot0):
    A=body_A(f); B,tr=body_B(f)
    if tr: trunc_n+=1
    ra,rb=tail(A),tail(B); ha,hb=hr(A),hr(B); va,vb=vtr(A),vtr(B)
    res[f]=(ra,rb,len(A),len(B),sorted(ha),sorted(hb),va,vb)
    if ha!=hb or va!=vb or ra!=rb: flip.append(f)
cA=collections.Counter(v[0] for v in res.values())
cB=collections.Counter(v[1] for v in res.values())
def grp(c,p):
    return sum(v for k,v in c.items() if k.startswith(p))
print('\n=== slot0 唯一函数 %d ==='%len(res))
print('A(首 ret 截断): D=%d Q=%d J=%d 其他=%s'%(grp(cA,'D'),cA.get('Q',0),cA.get('J',0),{k:v for k,v in cA.items() if not k[0] in 'DQJ'}))
print('B(可靠定界)  : D=%d Q=%d J=%d 其他=%s'%(grp(cB,'D'),cB.get('Q',0),cB.get('J',0),{k:v for k,v in cB.items() if not k[0] in 'DQJ'}))
hrA=sum(1 for v in res.values() if v[4]); hrB=sum(1 for v in res.values() if v[5])
vtrA=sum(1 for v in res.values() if v[6]); vtrB=sum(1 for v in res.values() if v[7])
print('体内有 HRESULT 的 slot0 函数: A=%d B=%d'%(hrA,hrB))
print('体内有 vptr 复位的 slot0 函数: A=%d B=%d'%(vtrA,vtrB))
QA=[f for f,v in res.items() if v[0]=='Q']; QB=[f for f,v in res.items() if v[1]=='Q']
print('Q 族 A=%d 其中 HRESULT=%d vptr=%d'%(len(QA),sum(1 for f in QA if res[f][4]),sum(1 for f in QA if res[f][6])))
print('Q 族 B=%d 其中 HRESULT=%d vptr=%d'%(len(QB),sum(1 for f in QB if res[f][5]),sum(1 for f in QB if res[f][7])))
print('D 族 B vptr 复位=%d / %d'%(sum(1 for v in res.values() if v[1]=='D' and v[7]),grp(cB,'D')))
print('truncated=%d  翻转函数=%d'%(trunc_n,len(flip)))
for f in flip[:15]:
    v=res[f]; print('  %08x A:%s/%d条 hr=%s vtr=%d | B:%s/%d条 hr=%s vtr=%d'%(
      f,v[0],v[2],[hex(x) for x in v[4]],v[6],v[1],v[3],[hex(x) for x in v[5]],v[7]))
json.dump({'cols':len(cols),'window':window,'vtables':len(KEEP),'slot0_uniq':len(slot0),
 'A':dict(cA),'B':dict(cB),'hrA':hrA,'hrB':hrB,'vtrA':vtrA,'vtrB':vtrB,
 'Q_A':len(QA),'Q_A_hr':sum(1 for f in QA if res[f][4]),'Q_A_vtr':sum(1 for f in QA if res[f][6]),
 'Q_B':len(QB),'Q_B_hr':sum(1 for f in QB if res[f][5]),'Q_B_vtr':sum(1 for f in QB if res[f][7]),
 'D_B_vtr':sum(1 for v in res.values() if v[1]=='D' and v[7]),
 'trunc':trunc_n,'flip_n':len(flip),'flips':[hex(x) for x in flip],
 'flip_detail':[[hex(f)]+list(res[f]) for f in flip],
 'PASS':PASS,'FAIL':FAIL,'log':LOG},open('_r209/m169.json','w'),indent=1,ensure_ascii=False)
print('\n'.join(LOG)); print('PASS=%d FAIL=%d'%(PASS,FAIL))

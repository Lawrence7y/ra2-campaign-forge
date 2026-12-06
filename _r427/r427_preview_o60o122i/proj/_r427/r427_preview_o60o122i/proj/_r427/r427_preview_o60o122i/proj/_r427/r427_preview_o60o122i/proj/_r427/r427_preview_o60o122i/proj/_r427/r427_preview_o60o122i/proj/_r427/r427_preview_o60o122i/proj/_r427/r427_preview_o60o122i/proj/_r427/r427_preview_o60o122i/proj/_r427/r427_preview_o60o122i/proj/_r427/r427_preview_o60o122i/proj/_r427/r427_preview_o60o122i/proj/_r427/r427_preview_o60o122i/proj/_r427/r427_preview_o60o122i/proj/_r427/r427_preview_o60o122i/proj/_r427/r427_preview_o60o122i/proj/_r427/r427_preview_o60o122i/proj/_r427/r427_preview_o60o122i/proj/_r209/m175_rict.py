# -*- coding: utf-8 -*-
"""R209-s16 m175（主会话定稿）：口径 C = 首终止指令截断，仅当「紧随其后的地址是本体内某分支的目标」时才续解
依据：0x414290 的第二分支 0x4142da 由 0x4142bf 的 je 指向（分支目标证据），
     而 0x6c10d0 的后续字节 8b54240c... 无任何分支指向 ⇒ 属下一个函数，不得吞入。
"""
import sys,struct,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
RAW=P.RAW; r2o=P.r2o; dw=P.dw
MD=Cs(CS_ARCH_X86,CS_MODE_32); MD.detail=True
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
RLO=P.B['.rdata']['lo']; RHI=P.B['.rdata']['hi_file']
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s | %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s | %s'%(n,d))
def named(td,m=256):
    o=P.r2o(td+8)
    if o is None: return None
    e=RAW.find(b'\0',o,o+m); return None if e<0 else RAW[o:e].decode('latin1')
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
ck('H1. RTTI COL=1214/表=1214/slot0 唯一=891', len(cols)==1214 and len(KEEP)==1214 and len(slot0)==891,'%d/%d/%d'%(len(cols),len(KEEP),len(slot0)))
def body(f,cap=1200,mode='C'):
    """mode A=首终止即停；C=首终止后仅当下一地址是本体内分支目标才续解（迭代到不动点）"""
    o=r2o(f)
    ins=list(MD.disasm(RAW[o:o+8*cap],f,count=cap))
    if mode=='A':
        out=[]
        for i in ins:
            out.append(i)
            if i.mnemonic.startswith('ret') or i.mnemonic=='int3' or i.mnemonic=='jmp': break
        return out
    keep=[]; k=0; n=len(ins)
    while k<n:
        i=ins[k]; keep.append(i); k+=1
        term = i.mnemonic.startswith('ret') or i.mnemonic=='int3' or i.mnemonic=='jmp'
        if not term: continue
        if k>=n: break
        nxt=ins[k].address
        tgts=set()
        for j in keep:
            if j.mnemonic.startswith('j') or j.mnemonic=='call':
                for op in j.operands:
                    if op.type==X86_OP_IMM: tgts.add(op.imm)
        if nxt in tgts: continue
        break
    return keep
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
res={}; flips=[]
for f in sorted(slot0):
    A=body(f,mode='A'); C=body(f,mode='C')
    ra,rc=tail(A),tail(C); ha,hc=hr(A),hr(C); va,vc=vtr(A),vtr(C)
    res[f]=(ra,rc,len(A),len(C),(A[-1].address+A[-1].size-f) if A else 0,(C[-1].address+C[-1].size-f) if C else 0,sorted(ha),sorted(hc),va,vc)
    if ha!=hc or va!=vc or ra!=rc: flips.append(f)
cA=collections.Counter(v[0] for v in res.values()); cC=collections.Counter(v[1] for v in res.values())
def g(c,ch): return sum(v for k,v in c.items() if k.startswith(ch))
print('=== slot0 唯一 %d ==='%len(res))
print('A_hist: D=%d Q=%d J=%d 其他=%s'%(g(cA,'D'),cA.get('Q',0),cA.get('J',0),{k:v for k,v in cA.items() if k[0] not in 'DQJ'}))
print('C_rict: D=%d Q=%d J=%d 其他=%s'%(g(cC,'D'),cC.get('Q',0),cC.get('J',0),{k:v for k,v in cC.items() if k[0] not in 'DQJ'}))
ck('H2. A_hist 复现 764/94/33', g(cA,'D')==764 and cA.get('Q',0)==94 and cA.get('J',0)==33,'%d/%d/%d'%(g(cA,'D'),cA.get('Q',0),cA.get('J',0)))
ck('H3. C_rict 下全部 slot0 仍以终止指令收尾（无 X）', all(not v[1].startswith('X') for v in res.values()),
   str({k:v for k,v in cC.items() if k.startswith('X')}))
QA=[f for f,v in res.items() if v[0]=='Q']; QC=[f for f,v in res.items() if v[1]=='Q']
print('Q 族 A=%d hr=%d vtr=%d | C=%d hr=%d vtr=%d'%(len(QA),sum(1 for f in QA if res[f][6]),sum(1 for f in QA if res[f][8]),
      len(QC),sum(1 for f in QC if res[f][7]),sum(1 for f in QC if res[f][9])))
print('D 族 A=%d vtr=%d | C=%d vtr=%d'%(g(cA,'D'),sum(1 for v in res.values() if v[0]=='D' and v[8]),g(cC,'D'),sum(1 for v in res.values() if v[1]=='D' and v[9])))
n73A=[f for f,v in res.items() if v[4]==73]
print('A 口径 73B=%d ；C 口径 73B=%d ；A=73 且 C!=73 的=%d'%(len(n73A),sum(1 for v in res.values() if v[5]==73),sum(1 for f in n73A if res[f][5]!=73)))
print('翻转=%d'%len(flips))
for f in flips:
    v=res[f]; print('  %08x A:%s/%dB hr=%s vtr=%d | C:%s/%dB hr=%s vtr=%d'%(f,v[0],v[4],[hex(x) for x in v[6]],v[8],v[1],v[5],[hex(x) for x in v[7]],v[9]))
json.dump({'cols':len(cols),'vtables':len(KEEP),'slot0':len(slot0),'A':dict(cA),'C':dict(cC),
 'Q_A':len(QA),'Q_A_hr':sum(1 for f in QA if res[f][6]),'Q_C':len(QC),'Q_C_hr':sum(1 for f in QC if res[f][7]),
 'D_A_vtr':sum(1 for v in res.values() if v[0]=='D' and v[8]),'D_C_vtr':sum(1 for v in res.values() if v[1]=='D' and v[9]),
 'n73A':len(n73A),'n73C':sum(1 for v in res.values() if v[5]==73),'flip_n':len(flips),'flips':[hex(x) for x in flips],
 'detail':{('%08x'%f):res[f] for f in res},'PASS':PASS,'FAIL':FAIL,'log':LOG},open('_r209/m175.json','w'),indent=1,ensure_ascii=False)
print('\n'.join(LOG)); print('PASS=%d FAIL=%d'%(PASS,FAIL))

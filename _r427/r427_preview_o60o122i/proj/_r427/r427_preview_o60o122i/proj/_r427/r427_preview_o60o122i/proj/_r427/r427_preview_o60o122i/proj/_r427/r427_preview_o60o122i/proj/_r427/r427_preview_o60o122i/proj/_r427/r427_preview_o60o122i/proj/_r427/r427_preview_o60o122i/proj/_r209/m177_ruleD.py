# -*- coding: utf-8 -*-
"""R209-s16 m177（定稿）：续解规则的三种触发集对照
 C  = 下一地址是本体内 j*/call 目标即续解
 D  = 只认条件/无条件跳转(jcc/jmp)目标，不认 call 目标（防「相邻虚函数入口恰为本体 call 目标」混淆）
 E  = 只认 jcc 目标（排除 jmp）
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
def body(f,mode,cap=1200):
    o=r2o(f); ins=list(MD.disasm(RAW[o:o+8*cap],f,count=cap))
    if mode=='A':
        out=[]
        for i in ins:
            out.append(i)
            if i.mnemonic.startswith('ret') or i.mnemonic=='int3' or i.mnemonic=='jmp': break
        return out
    keep=[]; k=0; n=len(ins)
    while k<n:
        i=ins[k]; keep.append(i); k+=1
        if i.bytes==b'\x90' and i.address>f: break
        if i.mnemonic=='int3' and i.address>f: break
        if not (i.mnemonic.startswith('ret') or i.mnemonic=='int3' or i.mnemonic=='jmp'): continue
        if k>=n: break
        nxt=ins[k].address
        tg=set()
        for j in keep:
            isbr = j.mnemonic.startswith('j')
            iscall = j.mnemonic=='call'
            if (mode=='C' and (isbr or iscall)) or (mode=='D' and isbr) or (mode=='E' and (isbr and j.mnemonic!='jmp')):
                for op in j.operands:
                    if op.type==X86_OP_IMM: tg.add(op.imm)
        if nxt in tg: continue
        break
    terms=[j for j in keep if j.mnemonic.startswith('ret') or j.mnemonic=='jmp' or j.mnemonic=='int3']
    if not terms: return keep
    end=terms[-1].address+terms[-1].size
    return [i for i in keep if i.address<end]
def tail(b):
    m=b[-1].mnemonic; o=b[-1].op_str.strip()
    if m=='jmp': return 'J'
    if m.startswith('ret'):
        if o=='0xc': return 'Q'
        if o in ('','4','8'): return 'D'
        return 'R'+o
    return 'X'+m
def hr(b):
    return sorted({op.imm&0xffffffff for i in b for op in i.operands if op.type==X86_OP_IMM and (op.imm&0xffffffff) in (0x80004002,0x80004003)})
def vtr(b):
    return sum(1 for i in b if i.mnemonic=='mov' and len(i.operands)==2 and i.operands[0].type==X86_OP_MEM
               and i.operands[0].mem.base!=0 and i.operands[0].mem.index==0 and i.operands[1].type==X86_OP_IMM
               and RLO<=i.operands[1].imm<RHI)
out={}
for mode in ('A','C','D','E'):
    r={}
    for f in sorted(slot0):
        b=body(f,mode)
        r[f]=(tail(b),len(b),hr(b),vtr(b),(b[-1].address+b[-1].size-f) if b else 0)
    c=collections.Counter(v[0] for v in r.values())
    Q=[f for f,v in r.items() if v[0]=='Q']; Dg=[f for f,v in r.items() if v[0]=='D']
    n73=sum(1 for v in r.values() if v[4]==73)
    line='mode %s: %s | Q=%d hr=%d | D=%d vptr=%d | 73B=%d'%(mode,dict(c),len(Q),sum(1 for f in Q if r[f][2]),len(Dg),sum(1 for f in Dg if r[f][3]),n73)
    print(line)
    out[mode]={'counts':dict(c),'Q':len(Q),'Q_hr':sum(1 for f in Q if r[f][2]),'D':len(Dg),
               'D_vptr':sum(1 for f in Dg if r[f][3]),'n73':n73,
               'Q_no_hr':[hex(f) for f in Q if not r[f][2]],
               'detail':{('%08x'%f):r[f] for f in r}}
# 各口径互差
dA=out['A']['detail']; dD=out['D']['detail']; dC=out['C']['detail']
diffCD=[k for k in dD if dC[k]!=dD[k]]
print('\nC vs D 差异函数数=%d'%len(diffCD))
for k in diffCD[:12]:
    print('  %s C:%s/%d hr=%s | D:%s/%d hr=%s'%(k,dC[k][0],dC[k][1],[hex(x) for x in dC[k][2]],dD[k][0],dD[k][1],[hex(x) for x in dD[k][2]]))
print('\nA vs D 差异函数数=%d'%sum(1 for k in dA if dA[k]!=dD[k]))
json.dump(out,open('_r209/m177.json','w'),indent=1,ensure_ascii=False)

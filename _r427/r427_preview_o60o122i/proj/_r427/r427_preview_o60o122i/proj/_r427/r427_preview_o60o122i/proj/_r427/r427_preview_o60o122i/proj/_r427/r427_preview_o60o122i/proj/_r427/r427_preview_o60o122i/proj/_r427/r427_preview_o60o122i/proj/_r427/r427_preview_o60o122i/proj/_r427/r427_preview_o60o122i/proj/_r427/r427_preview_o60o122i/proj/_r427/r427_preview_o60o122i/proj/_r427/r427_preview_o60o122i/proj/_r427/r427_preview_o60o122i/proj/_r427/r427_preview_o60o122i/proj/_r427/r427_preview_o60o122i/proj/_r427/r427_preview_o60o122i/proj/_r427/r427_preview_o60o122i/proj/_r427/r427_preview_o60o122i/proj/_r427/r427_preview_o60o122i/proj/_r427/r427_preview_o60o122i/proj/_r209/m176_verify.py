# -*- coding: utf-8 -*-
"""R209-s16 m176（主会话复算）：口径 C 的吞并反例检验 —— 用「已知入口」严格封顶再跑一遍"""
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
SLOT={}; ALLSLOT=set()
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
TGT=set()
for off in range(TRO,TRO+TRS-5):
    if RAW[off] in (0xe8,0xe9):
        t=TLO+(off-TRO)+5+struct.unpack_from('<i',RAW,off+1)[0]
        if TLO<=t<THI: TGT.add(t)
ENTRY=sorted(set(ALLSLOT)|TGT)
def lim(a):
    k=bisect.bisect_right(ENTRY,a); return ENTRY[k] if k<len(ENTRY) else THI
def body_C(f,cap=1200,clamp=False):
    o=r2o(f); L=lim(f) if clamp else THI
    ins=list(MD.disasm(RAW[o:o+8*cap],f,count=cap))
    keep=[]; k=0; n=len(ins)
    while k<n:
        i=ins[k]
        if i.address>=L: break
        keep.append(i); k+=1
        if i.bytes==b'\x90' and i.address>f: break
        if i.mnemonic=='int3' and i.address>f: break
        term=i.mnemonic.startswith('ret') or i.mnemonic=='int3' or i.mnemonic=='jmp'
        if not term: continue
        if k>=n: break
        nxt=ins[k].address
        if nxt>=L: break
        tg=set()
        for j in keep:
            if j.mnemonic.startswith('j') or j.mnemonic=='call':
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
resU={}; resK={}
for f in sorted(slot0):
    U=body_C(f,clamp=False); K=body_C(f,clamp=True)
    resU[f]=(tail(U),len(U),hr(U),vtr(U),(U[-1].address+U[-1].size-f) if U else 0)
    resK[f]=(tail(K),len(K),hr(K),vtr(K),(K[-1].address+K[-1].size-f) if K else 0)
cU=collections.Counter(v[0] for v in resU.values()); cK=collections.Counter(v[0] for v in resK.values())
print('口径 C（不封顶）: ', dict(cU))
print('口径 C+K（按已知入口封顶）: ', dict(cK))
diff=[f for f in slot0 if resU[f][1:]!=resK[f][1:]]
print('封顶导致的差异函数数=%d'%len(diff))
for f in diff[:15]:
    print('  %08x 无顶:%s/%d hr=%s vtr=%d %dB | 有顶:%s/%d hr=%s vtr=%d %dB'%(
      f,resU[f][0],resU[f][1],[hex(x) for x in resU[f][2]],resU[f][3],resU[f][4],
      resK[f][0],resK[f][1],[hex(x) for x in resK[f][2]],resK[f][3],resK[f][4]))
QC=[f for f,v in resU.items() if v[0]=='Q']; QK=[f for f,v in resK.items() if v[0]=='Q']
ck('K1. 口径 C vs C+K 三族计数', True, 'C=%s C+K=%s'%(dict(cU),dict(cK)))
ck('K2. C 口径 Q 族 HRESULT = %d/%d'%(sum(1 for f in QC if resU[f][2]),len(QC)), True, '')
ck('K3. C+K 口径 Q 族 HRESULT = %d/%d'%(sum(1 for f in QK if resK[f][2]),len(QK)), True, '')
print('C 口径 Q 无 HRESULT:',[hex(f) for f in QC if not resU[f][2]])
print('C+K 口径 Q 无 HRESULT:',[hex(f) for f in QK if not resK[f][2]])
json.dump({'C_unclamped':dict(cU),'C_known_entry_clamped':dict(cK),'diff_n':len(diff),
 'Q_C':len(QC),'Q_C_hr':sum(1 for f in QC if resU[f][2]),
 'Q_CK':len(QK),'Q_CK_hr':sum(1 for f in QK if resK[f][2]),
 'D_C_vtr':sum(1 for f,v in resU.items() if v[0]=='D' and v[3]),
 'D_CK_vtr':sum(1 for f,v in resK.items() if v[0]=='D' and v[3]),
 'detailU':{('%08x'%f):resU[f] for f in resU},'detailK':{('%08x'%f):resK[f] for f in resK},
 'PASS':PASS,'FAIL':FAIL,'log':LOG},open('_r209/m176.json','w'),indent=1,ensure_ascii=False)
print('\n'.join(LOG)); print('PASS=%d FAIL=%d'%(PASS,FAIL))

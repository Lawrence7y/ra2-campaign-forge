# -*- coding: utf-8 -*-
"""R209-s15 m147：slot0 三类种群定稿断言（订正 m146 的 H2/H6/H7 三处计数口径后重算）
种群：
  D 族 = 析构/清理（ret 4 / ret 8 / 无操作数 ret）
  Q 族 = COM QueryInterface（ret 0xc，含 HRESULT E_POINTER 0x80004003 / E_NOINTERFACE 0x80004002）
  J 族 = 无条件 jmp 收尾（同类内折叠/尾调用）
"""
import sys,json,re,statistics
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; r2o=P.r2o; dw=P.dw
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
MD=Cs(CS_ARCH_X86,CS_MODE_32)
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s | %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s | %s'%(n,d))
cols={};o=RLO
while o<RHI-24:
    td=dw(o+12);cd=dw(o+16)
    if td and cd and P.where(td) in ('.data','.rdata') and P.where(cd)=='.rdata':
        nm=P.cstr(td+8,240)
        if nm and nm[:3] in (b'.?A',b'.?V',b'.?U'): cols[o]=nm.decode('latin1')
    o+=4
vtpos=[];o=RLO
while o<RHI-4:
    if dw(o) in cols: vtpos.append(o+4)
    o+=4
VTS=set(vtpos); SLOTS={}
for vt in VTS:
    p=vt;sl=[]
    while p<RHI-4:
        f=dw(p)
        if f is None or f in cols: break
        if TLO<=f<THI: sl.append(f);p+=4
        elif f==0: p+=4
        else: break
        if len(sl)>400: break
    SLOTS[vt]=sl
KEEP=[vt for vt in sorted(SLOTS) if SLOTS[vt]]
slotfn={vt:SLOTS[vt][0] for vt in KEEP}
clsof={}
for vt in KEEP: clsof.setdefault(slotfn[vt],cols.get(dw(vt-4)))
U0=sorted(clsof)
def dec(f,mx=600):
    o=r2o(f)
    if o is None: return []
    out=[]
    for i in MD.disasm(RAW[o:o+64*mx],f):
        out.append(i)
        if i.mnemonic.startswith('ret') or i.mnemonic=='int3' or i.mnemonic=='jmp': break
    return out
B={f:dec(f) for f in U0}
def tail(f):
    b=B[f]
    if not b: return ('undecoded','')
    return (b[-1].mnemonic,b[-1].op_str)
ck('I0. 表 1214 / 槽函数 6692 / slot0 唯一 891',
   len(SLOTS)==1214 and len({x for v in SLOTS.values() for x in v})==6692 and len(U0)==891,
   '%d/%d/%d'%(len(SLOTS),len({x for v in SLOTS.values() for x in v}),len(U0)))
g={}
for f in U0:
    mn,op=tail(f)
    if mn=='jmp': k='JMP'
    elif mn.startswith('ret'): k='ret '+op if op else 'ret'
    else: k=mn
    g.setdefault(k,[]).append(f)
D4=g.get('ret 4',[]);D8=g.get('ret 8',[]);D0=g.get('ret',[]);Q=g.get('ret 0xc',[]);J=g.get('JMP',[]);UD=g.get('undecoded',[])
J=[f for f in U0 if B[f] and B[f][-1].mnemonic=='jmp']
ck('I1. D 族（ret 4/8/无操作数）= 764',len(D4)+len(D8)+len(D0)==764,'ret4=%d ret8=%d ret0=%d sum=%d'%(len(D4),len(D8),len(D0),len(D4)+len(D8)+len(D0)))
ck('I2. Q 族（ret 0xc）= 94',len(Q)==94,'n=%d'%len(Q))
ck('I3. J 族（jmp 收尾）= 33',len(J)==33,'n=%d'%len(J))
ck('I4. 未解码 = 0',len(UD)==0,'n=%d'%len(UD))
ck('I5. 三族合计 == 891（全量交代）',len(D4)+len(D8)+len(D0)+len(Q)+len(J)==len(U0),
   'sum=%d uniq=%d'%(len(D4)+len(D8)+len(D0)+len(Q)+len(J),len(U0)))
# Q 族 = QueryInterface：查 HRESULT 常量
HR={0x80004003:'E_POINTER',0x80004002:'E_NOINTERFACE',0x80004005:'E_FAIL',0x80004001:'E_NOTIMPL',0:'S_OK'}
def hrhits(f):
    s=set()
    for x in B[f]:
        if x.mnemonic=='mov' and x.op_str.startswith('eax, 0x'):
            try: v=int(x.op_str.split('0x')[1],16)
            except ValueError: continue
            if v in HR: s.add(HR[v])
    return s
qh=[(hex(f),clsof[f],sorted(hrhits(f))) for f in Q]
q_with=len([x for x in qh if x[2]])
ck('I6. Q 族中体内出现 HRESULT 常量的比例 > 90%',q_with/len(Q)>0.90,'%d/%d=%.4f'%(q_with,len(Q),q_with/len(Q)))
ck('I7. Q 族中 I* 接口类或 ClassFactory/Enum/Sink 命名占比 > 60%',
   len([f for f in Q if re.search(r'ClassFactory|Enum|Sink|Notice|Conn|^\.\?AVI[A-Z]',clsof[f] or '')])/len(Q)>0.60,
   'n=%d/%d'%(len([f for f in Q if re.search(r'ClassFactory|Enum|Sink|Notice|Conn|^\.\?AVI[A-Z]',clsof[f] or '')]),len(Q)))
# D 族 = vptr 复位
def vtrs(f):
    r=[]
    for x in B[f]:
        if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [') and ', 0x' in x.op_str:
            try:t=int(x.op_str.rsplit(', 0x',1)[1],16)
            except ValueError:t=0
            if t in VTS: r.append(t)
    return r
d_vtr=len([f for f in D4+D8+D0 if vtrs(f)])
ck('I8. D 族中 vptr 复位占比 > 85%',d_vtr/764>0.85,'%d/764=%.4f'%(d_vtr,d_vtr/764))
q_vtr=len([f for f in Q if vtrs(f)])
ck('I9. Q 族中 vptr 复位占比 < 15%（区分度）',q_vtr/max(len(Q),1)<0.15,'%d/%d=%.4f'%(q_vtr,len(Q),q_vtr/max(len(Q),1)))
# 多 vptr 复位
mul=[f for f in U0 if len(set(vtrs(f)))>1]
ck('I10. 一次复位多个 vtable（多继承）的函数 74 个',len(mul)==74,'n=%d'%len(mul))
# 73 B 峰
c73=len([f for f in U0 if B[f] and B[f][-1].address+B[f][-1].size-f==73])
ck('I11. slot0 函数体字节 == 73 的峰 392',c73==392,'n=%d'%c73)
# J 族折叠：所有 jmp 目标与目标是否在 slot0 集内
jt=[(f,int(B[f][-1].op_str,16)) for f in J if B[f][-1].op_str.startswith('0x')]
ck('I13. J 族可解析 jmp 目标数 == 33',len(jt)==33,'n=%d'%len(jt))
inU=len([1 for f,t in jt if t in clsof])
ck('I12. J 族 33 条 jmp 目标中 >=20 条落在 slot0 集合内（同类内折叠）',inU>=20,'%d/%d'%(inU,len(jt)))
res={'tail':{k:len(v) for k,v in g.items()},'uniq_slot0':len(U0),
 'D':764,'Q':len(Q),'J':len(J),
 'q_hr':q_with,'q_named':len([f for f in Q if re.search(r'ClassFactory|Enum|Sink|Notice|Conn|^\.\?AVI[A-Z]',clsof[f] or '')]),
 'q_samples':qh[:8],'d_vtr':d_vtr,'q_vtr':q_vtr,'multi_vptr':len(mul),'c73':c73,'jmp_in_slot0':inU,
 'q_insn_median':statistics.median([len(B[f]) for f in Q]) if Q else None,
 'd_insn_median':statistics.median([len(B[f]) for f in D4]) if D4 else None,
 'asserts':{'pass':PASS,'fail':FAIL}}
json.dump(res,open('/home/t628/projects/ra2-campaign-forge/_r209/m147.json','w'),ensure_ascii=False,indent=1)
print('\n'.join(LOG));print('---');print(json.dumps(res,ensure_ascii=False,indent=1)[:2000])

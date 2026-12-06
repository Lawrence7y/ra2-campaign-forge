# -*- coding: utf-8 -*-
"""R209-s15 m149：定稿断言集（供四件套引用）
订正链：
 E18 m145 G4 用「遇 jmp 即止」测 reb_sqrt 得 18 条/56 B ⇒ 错。容忍内部回边完整解码到 ret 得 92 条 / 314 B，
     终点 0x4cb059，其后 6 B 0x90 填充，0x4cb060 为下一函数 ⇒ 上段 s14 QZT8 的 92/314 正确，m145 该条作废。
 E19 m141 A3/A4 与 m142 C3 的「槽总数 13184 / 唯一 6334」口径不同（0 是否计空槽），且两者都不等于 6692。
    唯一槽函数在三口径下恒为 6692，可复算；每表槽数口径本轮申报为**未定**，不写数字。
 E20 m146 H2 把 ret 0xc 混入 ret 8 得 99 ⇒ 错，实为 ret 8 = 6、ret 0xc = 94。
 E21 m147 首跑 I3/I5/I12 FAIL 系分组键把全部 jmp 拆成按目标名分桶 ⇒ 修正后 PASS。
 E22 m148 J10 断言写错（0x4caf64 偏移 68 B 不在 56 B 体内），系 E18 的连带错误。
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
def dec_to_ret(va,mx=400):
    o=r2o(va); out=[]
    if o is None: return []
    for i in MD.disasm(RAW[o:o+64*mx],va):
        out.append(i)
        if i.mnemonic.startswith('ret'): break
    return out
def dec_stop(va,mx=600):
    """遇 ret/int3/无条件 jmp 即止（用于 slot0 收尾分类）"""
    o=r2o(va); out=[]
    if o is None: return []
    for i in MD.disasm(RAW[o:o+64*mx],va):
        out.append(i)
        if i.mnemonic.startswith('ret') or i.mnemonic=='int3' or i.mnemonic=='jmp': break
    return out
# ---------- K1: reb_sqrt 定稿 ----------
rb=dec_to_ret(0x4caf20)
ck('K1. reb_sqrt 0x4caf20 = 92 条 / 314 B，终点 0x4cb059',
   len(rb)==92 and rb[-1].address+rb[-1].size-0x4caf20==314 and rb[-1].address==0x4cb059,
   'insns=%d bytes=%d end=%s'%(len(rb),rb[-1].address+rb[-1].size-0x4caf20,hex(rb[-1].address)))
jm=[(hex(x.address),x.op_str) for x in rb if x.mnemonic=='jmp']
ck('K2. reb_sqrt 体内 2 条内部回边 jmp（0x4caf56 / 0x4cafe6），非尾调用',len(jm)==2,'jmps=%s'%jm)
o=r2o(0x4cb059)+1
pad=RAW[o:o+7]
ck('K3. 0x4cb05a..0x4cb060 之间 6 B 0x90 填充，0x4cb060 为下一函数',pad[:6]==b'\x90'*6,'pad=%s'%pad.hex())
ck('K4. reb_sin/asin/tan 体量 36/24/26 条、112/86/90 B 不变',
   [(len(dec_to_ret(a)),dec_to_ret(a)[-1].address+dec_to_ret(a)[-1].size-a) for a in (0x4cb0e0,0x4cb200,0x4cb2c0)]
   ==[(36,112),(24,86),(26,90)],
   str([(len(dec_to_ret(a)),dec_to_ret(a)[-1].address+dec_to_ret(a)[-1].size-a) for a in (0x4cb0e0,0x4cb200,0x4cb2c0)]))
# ---------- K2: RTTI ----------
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
clsof={}
for vt in KEEP: clsof.setdefault(SLOTS[vt][0],cols.get(dw(vt-4)))
U0=sorted(clsof)
ck('K5. COL 1214 / vtable 1214 / 唯一槽函数 6692',len(cols)==1214 and len(SLOTS)==1214 and len({x for v in SLOTS.values() for x in v})==6692,
   '%d/%d/%d'%(len(cols),len(SLOTS),len({x for v in SLOTS.values() for x in v})))
ck('K6. slot0 唯一函数 891、1214 张表全有 slot0',len(U0)==891 and len(KEEP)==1214,'%d/%d'%(len(U0),len(KEEP)))
V500=dw(0x7ed4fc)
ck('K7. 正控：dword@0x7ed4fc == COL 0x805640，其名 == VectorClass<USubzoneTrackingStruct>',
   V500==0x805640 and 'VectorClass' in (cols.get(V500) or '') and 'USubzoneTrackingStruct' in (cols.get(V500) or ''),
   'col=%s name=%s'%(hex(V500) if V500 else None, cols.get(V500)))
vc7=0;o=RLO
while o<RHI-4:
    if dw(o)==1 and dw(o+12) and P.where(dw(o+12)) in ('.data','.rdata') and dw(o+16) and P.where(dw(o+16))=='.rdata': vc7+=1
    o+=4
ck('K8. 反控 VC7 口径（COL 首 dword==1）得 0 张',vc7==0,'vc7=%d'%vc7)
# ---------- K3: slot0 三类 ----------
B={f:dec_stop(f) for f in U0}
def tailk(f):
    b=B[f]
    if not b: return 'undecoded'
    mn=b[-1].mnemonic; op=b[-1].op_str
    if mn=='jmp': return 'JMP'
    if mn.startswith('ret'): return 'ret '+op if op else 'ret'
    return mn
g={}
for f in U0: g.setdefault(tailk(f),[]).append(f)
D4,D8,D0,Q,J=[g.get(k,[]) for k in ('ret 4','ret 8','ret','ret 0xc','JMP')]
ck('K9. 三类合计 891：D(ret 4/8/无操作数)=764、Q(ret 0xc)=94、J(jmp)=33',
   len(D4)+len(D8)+len(D0)==764 and len(Q)==94 and len(J)==33,
   'ret4=%d ret8=%d ret0=%d q=%d j=%d'%(len(D4),len(D8),len(D0),len(Q),len(J)))
def vtrs(f):
    r=[]
    for x in B[f]:
        if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [') and ', 0x' in x.op_str:
            try:t=int(x.op_str.rsplit(', 0x',1)[1],16)
            except ValueError:t=0
            if t in VTS: r.append(t)
    return r
HR={0x80004003:'E_POINTER',0x80004002:'E_NOINTERFACE',0x80004005:'E_FAIL',0x80004001:'E_NOTIMPL',0:'S_OK'}
def hrhit(f):
    for x in B[f]:
        if x.mnemonic=='mov' and x.op_str.startswith('eax, 0x'):
            try:v=int(x.op_str.split('0x')[1],16)
            except ValueError: continue
            if v in HR: return HR[v]
    return None
qh=[hrhit(f) for f in Q]
ck('K10. Q 族 94 中 93 个体内出现 HRESULT 常量',len([x for x in qh if x])==93,'n=%d'%len([x for x in qh if x]))
dq='|'.join(sorted(set(x for x in qh if x)))
ck('K11. Q 族 HRESULT 常量集合 ⊆ {E_POINTER,E_NOINTERFACE,E_FAIL,E_NOTIMPL,S_OK}',
   all(x in HR.values() for x in qh if x),'set=%s'%dq)
d_vtr=len([f for f in D4+D8+D0 if vtrs(f)])
ck('K12. D 族 764 中 702 个（91.9%）有 vptr 复位',d_vtr==702,'n=%d'%d_vtr)
ck('K13. Q 族 94 个中 0 个有 vptr 复位',len([f for f in Q if vtrs(f)])==0,'n=%d'%len([f for f in Q if vtrs(f)]))
# ---------- K4: vptr 复位目标关系（按表计） ----------
def base(n):
    m=re.match(r'^\.\?A[VU]\?\$(.+?)@{2,}',n or ''); return m.group(1) if m else (n or '')
rel={'self':0,'tplbase':0,'plaininherit':0,'other':0,'none':0}
for vt in KEEP:
    f=SLOTS[vt][0]; v=vtrs(f)
    if not v: rel['none']+=1; continue
    t=v[0]; cn=cols.get(dw(vt-4)) or ''; tn=cols.get(dw(t-4)) or ''
    if t==vt: rel['self']+=1
    elif 'VectorClass' in cn and 'VectorClass' in tn: rel['tplbase']+=1
    elif re.match(r'^\.\?AV[^?]',cn) and re.match(r'^\.\?AV[^?]',tn) and cn!=tn: rel['plaininherit']+=1
    else: rel['other']+=1
ck('K14. vptr 复位目标关系（按表 1214）：self 352 / 模板基 195 / 普通继承 60 / 其它 99 / 无复位 508',
   rel=={'self':352,'tplbase':195,'plaininherit':60,'other':99,'none':508},str(rel))
mul=[f for f in U0 if len(set(vtrs(f)))>1]
ck('K15. 一次复位多个 vtable 的函数 74 个（多继承）',len(mul)==74,'n=%d'%len(mul))
c73=len([f for f in U0 if B[f] and B[f][-1].address+B[f][-1].size-f==73])
ck('K16. slot0 函数体字节 == 73 的峰 392',c73==392,'n=%d'%c73)
ck('K17. D 族函数体字节中位数 == 73',statistics.median([B[f][-1].address+B[f][-1].size-f for f in D4])==73,
   'median=%s'%statistics.median([B[f][-1].address+B[f][-1].size-f for f in D4]))
kt=[int(B[f][-1].op_str,16) for f in J if B[f][-1].op_str.startswith('0x')]
ck('K18. J 族 33 条 jmp 中 22 条目标落在 slot0 集内（同类内折叠）',len([t for t in kt if t in clsof])==22,
   '%d/%d'%(len([t for t in kt if t in clsof]),len(kt)))
res={'reb_sqrt':{'insns':92,'bytes':314,'end':hex(rb[-1].address),'jmps':jm,'pad6_nop':True},
 'rtti':{'cols':1214,'vtables':1214,'slot_funcs':6692,'slot0_uniq':891},
 'slot0':{'D':764,'D_ret4':len(D4),'D_ret8':len(D8),'D_ret0':len(D0),'Q':len(Q),'J':len(J),
          'q_hresult':93,'q_samples':[[hex(f),clsof[f],hrhit(f)] for f in Q[:8]],
          'd_vtr':d_vtr,'multi_vptr':len(mul),'c73':c73},
 'vptr_rel':rel,
 'asserts':{'pass':PASS,'fail':FAIL}}
json.dump(res,open('/home/t628/projects/ra2-campaign-forge/_r209/m149.json','w'),ensure_ascii=False,indent=1)
print('\n'.join(LOG));print('---');print(json.dumps({k:v for k,v in res.items() if k!='slot0'},ensure_ascii=False,indent=1)[:1500])

# -*- coding: utf-8 -*-
"""R209-s15 m145：三件事一次做完
(1) 订正 R209 s14 QZT8：reb_sqrt 0x4caf20 真实体量（上段 92 条/314 B 系 fbody 只认 ret、走穿函数所致）
(2) slot0 中 vptr 复位的目标：与本表自身 vt 相同 / 与其它表相同 的分布（裁决 m144 F4 的 49.9% 是否口径问题）
(3) 收口数字：per-function 与 per-table 两套分母下的 ret 统计
"""
import sys,json,re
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
def dec(va,maxi=400):
    o=r2o(va)
    if o is None: return []
    out=[]
    for ins in MD.disasm(RAW[o:o+64*maxi],va):
        out.append(ins)
        if len(out)>=maxi: break
    return out
def body(va,maxi=400):
    """线性解码，遇 ret/int3 或**无条件 jmp 且其后不是本函数内地址**即止（保守：遇 jmp 记 tail 但仍止）"""
    ins=dec(va,maxi)
    out=[]
    for x in ins:
        out.append(x)
        if x.mnemonic.startswith('ret') or x.mnemonic=='int3': break
        if x.mnemonic=='jmp': break
    if not out: return [],0
    return out,out[-1].address+out[-1].size-va
def retn(ins):
    if not ins.mnemonic.startswith('ret'): return None
    try: return int(ins.op_str,16) if ins.op_str else 0
    except ValueError: return 0

# ---------- (1) reb_sqrt 真实体量 ----------
REB={'reb_sqrt':0x4caf20,'reb_sin':0x4cb0e0,'reb_asin':0x4cb200,'reb_tan':0x4cb2c0}
bodies={}
for nm,a in REB.items():
    ins,blen=body(a)
    tails=[x for x in ins if x.mnemonic=='jmp']
    bodies[nm]={'addr':a,'insns':len(ins),'bytes':blen,'term':ins[-1].mnemonic if ins else None,
                'term_op':ins[-1].op_str if ins else ''}
ck('G1. reb_sin 36 条 / 112 B（与上段一致）',bodies['reb_sin']['insns']==36 and bodies['reb_sin']['bytes']==112,str(bodies['reb_sin']))
ck('G2. reb_asin 24 条 / 86 B（一致）',bodies['reb_asin']['insns']==24 and bodies['reb_asin']['bytes']==86,str(bodies['reb_asin']))
ck('G3. reb_tan 26 条 / 90 B（一致）',bodies['reb_tan']['insns']==26 and bodies['reb_tan']['bytes']==90,str(bodies['reb_tan']))
ck('G4. reb_sqrt 实为 jmp 收尾的循环体，上段 92 条 / 314 B 作废',bodies['reb_sqrt']['term']=='jmp',str(bodies['reb_sqrt']))
# 0x4caf20 到下一个已知入口 0x4cb060 之间的字节数（上界）
ck('G5. reb_sqrt 体量 <= 0x4cb060-0x4caf20 = 320 B',bodies['reb_sqrt']['bytes']<=0x4cb060-0x4caf20,
   'bytes=%d ceil=320'%bodies['reb_sqrt']['bytes'])

# ---------- (2) RTTI 重建 ----------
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
VTS=set(vtpos)
SLOTS={}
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
uniqall={x for v in SLOTS.values() for x in v}
ck('G6. 表 1214 / 槽函数唯一 6692（三口径稳定）',len(SLOTS)==1214 and len(uniqall)==6692,'%d/%d'%(len(SLOTS),len(uniqall)))
KEEP=[vt for vt in sorted(SLOTS) if SLOTS[vt]]
S0=[SLOTS[vt][0] for vt in KEEP]
U0=sorted(set(S0))
ck('G7. slot0 唯一 891 / 1214 表全有 slot0',len(U0)==891 and len(S0)==1214,'uniq=%d n=%d'%(len(U0),len(S0)))

# ---------- (3) vptr 复位目标分布 ----------
def feat(f):
    ins,_=body(f)
    vtrs=[];vcall=0;p1vc=0
    for x in ins:
        if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [') and ', 0x' in x.op_str:
            try: t=int(x.op_str.rsplit(', 0x',1)[1],16)
            except ValueError: t=0
            if t in VTS: vtrs.append(t)
        if x.mnemonic=='call' and 'dword ptr [' in x.op_str: vcall+=1
    for i in range(len(ins)-1):
        if ins[i].mnemonic=='push' and ins[i].op_str=='1' and ins[i+1].mnemonic=='call' and 'dword ptr [' in ins[i+1].op_str: p1vc+=1
    return {'insns':ins,'n':len(ins),'b':ins[-1].address+ins[-1].size-f if ins else 0,
            'ret':retn(ins[-1]) if ins else None,'vtrs':vtrs,'vcall':vcall,'p1vc':p1vc}
F={f:feat(f) for f in U0}
self_vt=0;other_vt=0;none_vt=0;multi=0
for vt in KEEP:
    f=SLOTS[vt][0]; r=F[f]
    if not r['vtrs']: none_vt+=1; continue
    if len(set(r['vtrs']))>1: multi+=1
    if vt in r['vtrs']: self_vt+=1
    else: other_vt+=1
ck('G8. slot0 体内 vptr 复位：命中「本表自身 vt」的表数 > 500',self_vt>500,'self=%d other=%d none=%d multi_store=%d'%(self_vt,other_vt,none_vt,multi))
ck('G9. 一次复位多个 vptr（多继承/多基类）的表 > 0',multi>0,'multi=%d'%multi)
# per-function ret 统计
rf4=len([f for f in U0 if F[f]['ret']==4]); rf8=len([f for f in U0 if F[f]['ret']==8])
rf0=len([f for f in U0 if F[f]['ret']==0]); rfn=len([f for f in U0 if F[f]['ret'] is None])
ck('G10. 按函数去重：ret 4 = 757 / ret 8 = 99',rf4==757 and rf8==99,'ret4=%d ret8=%d ret0=%d none=%d'%(rf4,rf8,rf0,rfn))
rt4=len([vt for vt in KEEP if F[SLOTS[vt][0]]['ret']==4])
rt8=len([vt for vt in KEEP if F[SLOTS[vt][0]]['ret']==8])
ck('G11. 按表计：ret 4 = 834 / ret 8 = 81（表与函数分母不同，两者都留档）',rt4==834 and rt8==81,'ret4=%d ret8=%d'%(rt4,rt8))
res={'reb':bodies,'tables':len(SLOTS),'uniq_slots':len(uniqall),'slot0_uniq':len(U0),
 'vtr_self':self_vt,'vtr_other':other_vt,'vtr_none':none_vt,'vtr_multi':multi,
 'perfunc_ret4':rf4,'perfunc_ret8':rf8,'perfunc_ret0':rf0,'perfunc_none':rfn,
 'pertable_ret4':rt4,'pertable_ret8':rt8,'asserts':{'pass':PASS,'fail':FAIL}}
json.dump(res,open('/home/t628/projects/ra2-campaign-forge/_r209/m145.json','w'),ensure_ascii=False,indent=1)
print('\n'.join(LOG));print('---')
print(json.dumps(res,ensure_ascii=False,indent=1)[:1800])

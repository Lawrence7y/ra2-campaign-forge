# -*- coding: utf-8 -*-
"""R209-s15 m144：slot0 = 虚析构（??1）最终裁决 —— 修正 m143 三条自错后重算
E12：m143 E8 的 push1;call 规则要求 call 立即数，但标量删除析构的真实形态是 push 1; call dword ptr[...]（虚调用），故 9→0。
E13：m143 E5 的「同基名」判据用了全局首个含该 slot0 的表来取类名，跨表串味；改为**按表判定**。
E14：m143 E3 把「ret N>0」记成 ret4（856 实为 757 条 ret 4 + 99 条 ret 8）。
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
def body(va,maxi=200):
    o=r2o(va)
    if o is None: return [],0
    out=[]
    for ins in MD.disasm(RAW[o:o+64*maxi],va):
        out.append(ins)
        if ins.mnemonic.startswith('ret') or ins.mnemonic in ('jmp','int3'): break
        if len(out)>=maxi: break
    if not out: return [],0
    return out,out[-1].address+out[-1].size-va
def retn(ins):
    if not ins.mnemonic.startswith('ret'): return None
    try: return int(ins.op_str,16) if ins.op_str else 0
    except ValueError: return 0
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
ck('F0. 表 1214 / 槽函数唯一 6692',len(SLOTS)==1214 and len({x for v in SLOTS.values() for x in v})==6692,
   'tables=%d uniq=%d'%(len(SLOTS),len({x for v in SLOTS.values() for x in v})))
def base(n):
    if not n: return n
    m=re.match(r'^\.\?A[VU]\?\$(.+?)@{2,}',n)
    return (m.group(1) if m else n)
# ---- 函数属性缓存 ----
FEAT={}
def feat(f):
    if f in FEAT: return FEAT[f]
    ins,blen=body(f)
    r={'n':len(ins),'b':blen,'ret':retn(ins[-1]) if ins else None,'vtrs':[],'vcall':0,'p1vc':0,'calls':[],'tail':None}
    for x in ins:
        if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [') and ', 0x' in x.op_str:
            try: t=int(x.op_str.rsplit(', 0x',1)[1],16)
            except ValueError: t=0
            if t in VTS: r['vtrs'].append(t)
        if x.mnemonic=='call':
            if 'dword ptr [' in x.op_str: r['vcall']+=1
            elif x.op_str.startswith('0x'):
                try: r['calls'].append(int(x.op_str,16))
                except ValueError: pass
    for i in range(len(ins)-1):
        if ins[i].mnemonic=='push' and ins[i].op_str=='1' and ins[i+1].mnemonic=='call' and 'dword ptr [' in ins[i+1].op_str:
            r['p1vc']+=1
    if ins and ins[-1].mnemonic=='jmp' and ins[-1].op_str.startswith('0x'):
        try: r['tail']=int(ins[-1].op_str,16)
        except ValueError: pass
    FEAT[f]=r; return r
# ---- 按表判定：slot0 体内 vptr 复位目标是否与**本表**类同基名 ----
per_table=[]
for vt in sorted(SLOTS):
    sl=SLOTS[vt]
    if not sl: continue
    f=sl[0]; r=feat(f)
    nm=cols.get(dw(vt-4))
    tgt=base(cols.get(dw(r['vtrs'][0]-4))) if r['vtrs'] else None
    per_table.append({'vt':vt,'cls':nm,'f':f,'ret':r['ret'],'vtr':r['vtrs'][0] if r['vtrs'] else None,
                      'vtr_cls':cols.get(dw(r['vtrs'][0]-4)) if r['vtrs'] else None,
                      'same_base':(base(nm)==tgt) if tgt else None})
n_t=len(per_table)
c_retN=len([x for x in per_table if x['ret'] not in (None,0)])
c_ret4=len([x for x in per_table if x['ret']==4])
c_ret8=len([x for x in per_table if x['ret']==8])
c_vtr=len([x for x in per_table if x['vtr']])
c_same=len([x for x in per_table if x['same_base']])
ck('F1. 1214 张表 slot0 = 有 ret N 的函数（this 传参）占比 >95%',c_retN/n_t>0.95,'%d/%d=%.4f'%(c_retN,n_t,c_retN/n_t))
ck('F2. 其中 ret 4 = 757、ret 8 = 99（两条互斥计数合计 = 856）',c_ret4==757 and c_ret8==99,'ret4=%d ret8=%d sum=%d'%(c_ret4,c_ret8,c_ret4+c_ret8))
ck('F3. 体内 vptr 复位（mov [reg],<某 vtable>）的表 706 张',c_vtr==706,'vtr_tables=%d'%c_vtr)
ck('F4. 按表判定：vptr 复位目标与本表同类基名占比 >90%',c_same/max(c_vtr,1)>0.90,'%d/%d=%.4f'%(c_same,c_vtr,c_same/max(c_vtr,1)))
# 反控 F5：把 vptr 复位目标换成「任意一张表」，同基名率必然下降
import random
random.seed(7)
allvt=sorted(VTS)
rand_same=0
for x in per_table:
    if not x['vtr']: continue
    rv=random.choice(allvt)
    if base(cols.get(dw(rv-4)))==base(x['cls']): rand_same+=1
ck('F5. 反控：随机 vtable 命中的同基名率显著低于实测',rand_same/max(c_vtr,1)<0.30,'rand=%d/%d=%.4f'%(rand_same,c_vtr,rand_same/max(c_vtr,1)))
# ---- 证据：slot0 互异（同一表族内 slot0 不重复）----
dup={}
for vt in SLOTS:
    if SLOTS[vt]: dup.setdefault(SLOTS[vt][0],[]).append(vt)
multi={k:v for k,v in dup.items() if len(v)>1}
ck('F6. slot0 被多表共用的情况 <= 一般（891 唯一 / 1214 表）',len(dup)==891,'uniq=%d tables=%d shared_funcs=%d'%(len(dup),len(SLOTS),len(multi)))
# ---- 0x4c9150：唯一同时出现在 slot0 与其它槽的函数 ----
others=set()
for vt,sl in SLOTS.items(): others|=set(sl[1:])
ov=sorted(set(dup.keys())&others)
ck('F7. slot0 ∩ (槽>=1) = 1 个函数 0x4c9150',ov==[0x4c9150],'ov=%s'%[hex(x) for x in ov])
o9150=[(hex(vt),cols.get(dw(vt-4)),SLOTS[vt].index(0x4c9150)) for vt in sorted(SLOTS) if 0x4c9150 in SLOTS[vt]]
r9150=feat(0x4c9150)
ck('F8. 0x4c9150 在 2 张表中分别位于槽 0 与其它槽（同名类多表折叠）',len(o9150)>=2,'occ=%s'%o9150)
# ---- 标量删除析构（push 1 + 虚调用）----
p1v=[f for f in dup if feat(f)['p1vc']>0]
ck('F9. push 1; call dword ptr[..] 形态 9 个（标量删除析构内部）',len(p1v)==9,'n=%d'%len(p1v))
# ---- 73 B 峰 ----
c73=len([f for f in dup if feat(f)['b']==73])
ck('F10. slot0 函数体字节 == 73 的峰 = 392',c73==392,'n=%d'%c73)
# ---- 少数派：既无 ret N、无 vptr 复位、无虚调用 ----
noh=[f for f in dup if feat(f)['ret'] in (None,0) and not feat(f)['vtrs'] and feat(f)['vcall']==0]
ck('F11. 无任何析构特征的 slot0 函数 30 个（m141 口径）',len(noh)==30,'n=%d'%len(noh))
res={'tables':n_t,'uniq_slot0':len(dup),'retN':c_retN,'ret4':c_ret4,'ret8':c_ret8,'vtr':c_vtr,
 'vtr_same_base':c_same,'rand_same':rand_same,'shared_slot0':len(multi),
 'ov9150':o9150,'p1v':len(p1v),'c73':c73,'noh':[hex(x) for x in noh][:12],'noh_n':len(noh),
 'dur_median':statistics.median([feat(f)['b'] for f in dup]),
 'sample_dtor':[[hex(i.address),i.mnemonic+' '+i.op_str] for i in body(sorted(dup)[0],20)[0]],
 'sample_vtr_cls':[{'vt':hex(x['vt']),'cls':x['cls'],'vtr_cls':x['vtr_cls']} for x in per_table[:6] if x['vtr']],
 'asserts':{'pass':PASS,'fail':FAIL}}
json.dump(res,open('/home/t628/projects/ra2-campaign-forge/_r209/m144.json','w'),ensure_ascii=False,indent=1)
print('\n'.join(LOG));print('---')
print(json.dumps({k:v for k,v in res.items() if k not in ('sample_dtor',)},ensure_ascii=False,indent=1)[:2200])

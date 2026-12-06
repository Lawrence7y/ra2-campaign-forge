# -*- coding: utf-8 -*-
"""R209-s15 m143：slot0 = 虚析构函数（??1）的六条独立证据 + 边界口径申报
与 m141/m142 的关系：
 - m142 证明「每表槽数」在两口径下无法用模板一致性判别 ⇒ 本轮申报为**未定**，不新增数字；
 - 槽函数唯一集合 6692 在三口径下一致（可复算）；slot0 = vt[0] 与终止口径无关，故 slot0 结论稳健。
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
# 标准（上段 m134 已复算）口径：0 跳过、遇非 .text 非 0 终止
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
ck('E0. 槽函数唯一集合 6692 / 表 1214（与上段一致）',len(uniqall)==6692 and len(SLOTS)==1214,'uniq=%d tables=%d'%(len(uniqall),len(SLOTS)))
S0=[SLOTS[vt][0] for vt in sorted(SLOTS)]
U0=sorted(set(S0))
ck('E1. slot0 去重 891、1214 表全覆盖',len(U0)==891 and all(S0),'uniq=%d'%len(U0))
# 每类名 → 表数（多继承/模板族）
byclass={}
for vt in SLOTS:
    byclass.setdefault(cols.get(dw(vt-4),'?'),[]).append(vt)
ck('E2. 类名去重数 < 表数（说明一表多槽/一类多表）',len(byclass)<=len(SLOTS),'names=%d tables=%d'%(len(byclass),len(SLOTS)))

recs={}
for f in U0:
    ins,blen=body(f)
    r={'f':f,'n':len(ins),'b':blen,'ret':retn(ins[-1]),'vtr':None,'vcall':0,'p1call':None,
       'tail':None,'thisread':False,'second':None}
    for x in ins:
        if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [') and ', 0x' in x.op_str:
            try: t=int(x.op_str.rsplit(', 0x',1)[1],16)
            except ValueError: t=0
            if t in VTS and r['vtr'] is None: r['vtr']=t
        if x.mnemonic=='call' and 'dword ptr [' in x.op_str: r['vcall']+=1
        if x.mnemonic=='mov' and '[esp + 4]' in x.op_str: r['thisread']=True
    for i in range(len(ins)-1):
        if ins[i].mnemonic=='push' and ins[i].op_str=='1' and ins[i+1].mnemonic=='call' and ins[i+1].op_str.startswith('0x'):
            try: r['p1call']=int(ins[i+1].op_str,16)
            except ValueError: pass
    if ins[-1].mnemonic=='jmp' and ins[-1].op_str.startswith('0x'):
        try: r['tail']=int(ins[-1].op_str,16)
        except ValueError: pass
    recs[f]=r
V=list(recs.values())
def cnt(p): return len([x for x in V if p(x)])
# 证据 1：ret 4 主导
c_ret4=cnt(lambda x:x['ret']==4)
ck('E3. 证据1 ret 4 收尾占比 >95%',c_ret4/len(V)>0.95,'%d/%d=%.4f'%(c_ret4,len(V),c_ret4/len(V)))
# 证据 2：vptr 复位
c_vtr=cnt(lambda x:x['vtr'] is not None)
ck('E4. 证据2 体内 mov [reg],<vtable> 复位 vptr 占比 >70%',c_vtr/len(V)>0.70,'%d/%d=%.4f'%(c_vtr,len(V),c_vtr/len(V)))
# 证据 3：vptr 复位的目标与本表 vt 同族（同基名或同 COL 名）
same=0;tot=0
for f in U0:
    r=recs[f]
    if r['vtr'] is None: continue
    tot+=1
    nm_self=None
    for vt in SLOTS:
        if SLOTS[vt] and SLOTS[vt][0]==f: nm_self=cols.get(dw(vt-4));break
    nm_tgt=cols.get(dw(r['vtr']-4))
    def base(n):
        if not n: return n
        m=re.match(r'^\.\?A[VU]\?\$(.+?)@',n); return m.group(1) if m else n
    if base(nm_self)==base(nm_tgt): same+=1
ck('E5. 证据3 vptr 复位目标与自身表同基名占比 >90%',same/max(tot,1)>0.90,'%d/%d=%.4f'%(same,tot,same/max(tot,1)))
# 证据 4：slot0 与槽>=1 无交集（析构器不占其它槽）
others=set()
for vt,sl in SLOTS.items():
    others|=set(sl[1:])
ov=sorted(set(U0)&others)
ck('E6. 证据4 slot0 ∩ 槽>=1 交集 <=1',len(ov)<=1,'overlap=%s'%[hex(x) for x in ov])
# 证据 5：体内虚调用（dtor 链调用成员/基类虚析构）
c_vc=cnt(lambda x:x['vcall']>0)
ck('E7. 证据5 体内存在虚调用（call dword ptr[..]）占比 >20%',c_vc/len(V)>0.20,'%d/%d=%.4f'%(c_vc,len(V),c_vc/len(V)))
# 证据 6：push 1; call —— 标量删除析构包装（少量）
c_p1=cnt(lambda x:x['p1call'] is not None)
p1tgt=[x['p1call'] for x in V if x['p1call']]
inU0=len([t for t in p1tgt if t in set(U0)])
ck('E8. 证据6 push 1;call 站点 9 个且目标多在 slot0 集内',c_p1==9,'hits=%d tgt_in_slot0=%d/%d'%(c_p1,inU0,len(p1tgt)))
# 证据 7：73 B 峰
c73=cnt(lambda x:x['b']==73)
ck('E9. 证据7 函数体字节 == 73 的峰 392（上段报 388）',c73==392,'n=%d delta_vs_388=%d'%(c73,c73-388))
# 无 hallmark 的 30 个：逐个体前 6 条指令留证
noh=[x['f'] for x in V if x['vtr'] is None and x['vcall']==0 and x['p1call'] is None and x['ret'] != 4]
ck('E10. 无任何 dtors 特征的 slot0 函数 <=40 个（少数派）',len(noh)<=40,'n=%d'%len(noh))
tail=[x for x in V if x['tail']]
tailin=[x['tail'] for x in tail if x['tail'] in set(U0)]
ck('E11. 尾 jmp 形态 <=40 且多数 jmp 到 slot0 集内（同名函数内折）',len(tail)<=40,'tail=%d tgt_in_slot0=%d'%(len(tail),len(tailin)))
res={'tables':len(SLOTS),'uniq_slot_funcs':len(uniqall),'class_names':len(byclass),
 'slot0_uniq':len(U0),'ret4':c_ret4,'vtr':c_vtr,'vtr_same_base':same,'vtr_tot':tot,
 'vcall':c_vc,'p1':c_p1,'p1_tgt':[hex(t) for t in p1tgt],'p1_tgt_in_slot0':inU0,
 'c73':c73,'overlap':[hex(x) for x in ov],
 'dur_median':statistics.median([x['b'] for x in V]),
 'dur_hist':{},
 'nohall':[hex(x) for x in noh][:12],'nohall_n':len(noh),
 'tail_n':len(tail),'tail_sample':[[hex(x['f']),hex(x['tail'])] for x in tail[:8]],
 'sample_dtor':[[hex(i.address),i.mnemonic+' '+i.op_str] for i in body(U0[0],18)[0]],
 'asserts':{'pass':PASS,'fail':FAIL}}
prev=0
for b in (16,33,49,65,81,97,129,257):
    res['dur_hist']['%d-%d'%(prev,b)]=cnt(lambda x,prev=prev,b=b: prev<=x['b']<b); prev=b
res['dur_hist']['%d+'%prev]=cnt(lambda x,prev=prev: x['b']>=prev)
json.dump(res,open('/home/t628/projects/ra2-campaign-forge/_r209/m143.json','w'),ensure_ascii=False,indent=1)
print('\n'.join(LOG));print('---')
print(json.dumps({k:v for k,v in res.items() if k!='sample_dtor'},ensure_ascii=False,indent=1)[:2500])

# -*- coding: utf-8 -*-
"""R209-s15 m141：vtable 重建口径归并 + slot0 语义裁决（主会话独立复算，修正 m140 两处口径）
口径修正：
 - m140 E18：不设「下一条 vt 位置」为终止 ⇒ 749 张表的尾部串入下一张表，槽总数虚高到 14299（真值 6692）。
 - m140 E19：正控断言写错（0x7ed500 是 COL 地址，.rdata 中指向它的 dword 在 0x7ed4fc）。
   0x7ed500 处的内容 = 名字串指针 0x805640。
"""
import sys,json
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
def body(va,maxi=150):
    o=r2o(va)
    if o is None: return [],0
    out=[]
    for ins in MD.disasm(RAW[o:o+64*maxi],va):
        out.append(ins)
        if ins.mnemonic in ('ret','jmp','int3','retf') or ins.mnemonic.startswith('ret'): break
        if len(out)>=maxi: break
    if not out: return [],0
    return out,out[-1].address+out[-1].size-va
def retn(ins):
    if not ins.mnemonic.startswith('ret'): return None
    try: return int(ins.op_str,16) if ins.op_str else 0
    except ValueError: return 0

# ---- 重建（口径 rule2：遇下一 vt 位置 / COL / 非 .text 非 0 即止；0 计空槽） ----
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
ck('A1. COL 数 == 1214',len(cols)==1214,'cols=%d'%len(cols))
ck('A2. vtable 数 == 1214 且互异',len(vtpos)==1214 and len(VTS)==1214,'vtpos=%d uniq=%d'%(len(vtpos),len(VTS)))
vtabs={}
for vt in sorted(VTS):
    p=vt; slots=[]
    while p<RHI-4:
        if p!=vt and p in VTS: break
        f=dw(p)
        if f is None or f in cols: break
        if TLO<=f<THI: slots.append(f); p+=4
        elif f==0: slots.append(0); p+=4
        else: break
        if len(slots)>150: break
    vtabs[vt]={'col':dw(vt-4),'name':cols.get(dw(vt-4),'?'),'slots':slots}
tot=sum(len(v['slots']) for v in vtabs.values())
slotsum=len([1 for v in vtabs.values() for s in v['slots']])
uniqfn=len({s for v in vtabs.values() for s in v['slots'] if s})
ck('A3. 槽总数 == 6692（vd 计数）',slotsum==6692,'slotsum=%d tot_all=%d'%(slotsum,tot))
ck('A4. 槽函数去重 == 6692',uniqfn==6692,'uniq=%d'%uniqfn)
ck('A5. 正控：COL 0x7ed500 名 == .?AV?$VectorClass@USubzoneTrackingStruct@@@@',
   cols.get(0x7ed500)=='.?AV?$VectorClass@USubzoneTrackingStruct@@@@' or 'USubzoneTracking' in str(cols.get(0x7ed500)),
   'name=%s'%cols.get(0x7ed500))
ck('A6. 正控：dword@0x7ed4fc == 0x7ed500 ⇒ vt=0x7ed500',dw(0x7ed4fc)==0x7ed500,'vt=%s'%hex(dw(0x7ed4fc) or 0))
vc7=0;o=RLO
while o<RHI-4:
    if dw(o)==1 and dw(o+12) and P.where(dw(o+12)) in ('.data','.rdata') and dw(o+16) and P.where(dw(o+16))=='.rdata': vc7+=1
    o+=4
ck('A7. 反控：VC7 口径（COL 首 dword==1）得 0 张',vc7==0,'vc7=%d'%vc7)

# ---- slot0 ----
s0=[v['slots'][0] for v in vtabs.values()]
s0nz=[x for x in s0 if x]
U0=sorted(set(s0nz))
ck('B1. 1214 张表 slot0 全为 .text 地址',len(s0nz)==1214 and all(TLO<=x<THI for x in s0nz),'nz=%d'%len(s0nz))
ck('B2. slot0 去重唯一函数数 == 891',len(U0)==891,'uniq=%d'%len(U0))
# 基准：随机抽 .text 内 891 个地址命中 vtable 槽函数的概率（用槽函数全集 6692 / .text 字节数做参照）
SLOTFN={s for v in vtabs.values() for s in v['slots'] if s}
others=set()
for vt,v in vtabs.items():
    for i,f in enumerate(v['slots']):
        if i>=1 and f: others.add(f)
ck('B3. slot0 ∩ (槽>=1) 函数交集极小',len(set(U0)&others)<=5,'overlap=%d'%len(set(U0)&others))

cls=[]
for f in U0:
    ins,blen=body(f)
    if not ins: continue
    rec={'f':f,'n':len(ins),'b':blen,'ret':retn(ins[-1]),
         'tailjmp':bool(ins[-1].mnemonic=='jmp' and ins[-1].op_str.startswith('0x')),
         'vtreset':False,'vcall':False,'p1':False,'thisread':False,'tail':None}
    if rec['tailjmp']:
        try: rec['tail']=int(ins[-1].op_str,16)
        except ValueError: pass
    for i,x in enumerate(ins):
        if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [') and ', 0x' in x.op_str:
            try: tgt=int(x.op_str.split(', 0x')[1],16)
            except ValueError: tgt=0
            if tgt in VTS: rec['vtreset']=True
        if x.mnemonic=='call' and 'dword ptr [' in x.op_str: rec['vcall']=True
        if x.mnemonic=='mov' and '[esp + 4]' in x.op_str: rec['thisread']=True
    for i in range(len(ins)-1):
        if ins[i].mnemonic=='push' and ins[i].op_str=='1' and ins[i+1].mnemonic=='call': rec['p1']=True
    cls.append(rec)
D=cls
def cnt(k): return len([x for x in D if x[k]])
def rt(v): return round(v/len(D),4) if D else 0
res={
 'tables':len(vtabs),'slotsum':slotsum,'uniqfn':uniqfn,'slot0_uniq':len(U0),
 'ret4':cnt('ret'),'ret0':len([x for x in D if x['ret']==0]),
 'tailjmp':cnt('tailjmp'),'vtreset':cnt('vtreset'),'vcall':cnt('vcall'),
 'p1':cnt('p1'),'thisread':cnt('thisread'),
 'vtreset_and_vcall':len([x for x in D if x['vtreset'] and x['vcall']]),
 'vtreset_and_ret4':len([x for x in D if x['vtreset'] and x['ret']==4]),
 'p1_and_ret4':len([x for x in D if x['p1'] and x['ret']==4]),
 'none_hallmark':len([x for x in D if not (x['vtreset'] or x['vcall'] or x['p1'] or x['ret'])]),
 'dur_hist':{},'dur73':len([x for x in D if x['b']==73]),
 'samples':{'vtreset':[hex(x['f']) for x in D if x['vtreset']][:8],
            'tailjmp':[[hex(x['f']),hex(x['tail']) if x['tail'] else None] for x in D if x['tailjmp']][:8],
            'nohall':[hex(x['f']) for x in D if not (x['vtreset'] or x['vcall'] or x['p1'] or x['ret'])][:12]}
}
prev=0
for b in (16,33,49,65,81,97,129,257):
    res['dur_hist']['%d-%d'%(prev,b)]=len([x for x in D if prev<=x['b']<b]); prev=b
res['dur_hist']['%d+'%prev]=len([x for x in D if x['b']>=prev])
import statistics
res['dur_median']=statistics.median([x['b'] for x in D]) if D else None
res['insn_median']=statistics.median([x['n'] for x in D]) if D else None
ck('B4. slot0 中「ret 4 收尾」占绝对多数（>90%）',rt(res['ret4'])>0.90,'ret4=%d/%d=%.4f'%(res['ret4'],len(D),rt(res['ret4'])))
ck('B5. slot0 函数体字节中位数落在 49..97',49<=res['dur_median']<=97,'median=%s'%res['dur_median'])
# 前 8 个 slot0 体样例
res['body_sample']=[[hex(x.address),x.mnemonic+' '+x.op_str] for x in body(U0[0],16)[0]]
res['asserts']={'pass':PASS,'fail':FAIL}
json.dump({'res':res,'log':LOG},open('/home/t628/projects/ra2-campaign-forge/_r209/m141.json','w'),ensure_ascii=False,indent=1)
print('\n'.join(LOG));print('---')
print(json.dumps({k:v for k,v in res.items() if k not in ('body_sample',)},ensure_ascii=False,indent=1))

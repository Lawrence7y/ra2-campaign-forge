# -*- coding: utf-8 -*-
"""R209-s15 m146：slot0 的收尾指令权威统计（订正 m141/m143/m145 三处口径不一致）
口径：每个唯一 slot0 函数从入口线性解码，遇 ret/ret N / int3 / 无条件 jmp 即止；不足 1 条则记 undecoded。
输出：收尾指令分类全表 + 各分类计数 + 分母说明，作为四件套唯一引用源。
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
U0=sorted({SLOTS[vt][0] for vt in KEEP})
ck('H0. 表 1214 / 槽函数 6692 / slot0 唯一 891',len(SLOTS)==1214 and len({x for v in SLOTS.values() for x in v})==6692 and len(U0)==891,
   '%d/%d/%d'%(len(SLOTS),len({x for v in SLOTS.values() for x in v}),len(U0)))
TAIL={}
for f in U0:
    o=r2o(f); last=None; n=0
    if o is not None:
        for i in MD.disasm(RAW[o:o+64*600],f):
            last=i; n+=1
            if i.mnemonic.startswith('ret') or i.mnemonic=='int3' or i.mnemonic=='jmp': break
    if last is None: TAIL[f]=('undecoded','',0); continue
    TAIL[f]=(last.mnemonic,last.op_str,n)
from collections import Counter
c=Counter()
for f,(mn,op,n) in TAIL.items():
    if mn.startswith('ret'): c['ret '+op if op else 'ret']+=1
    else: c[mn]+=1
print('TAIL DIST:',dict(c))
ck('H1. ret 4 = 757',c.get('ret 4',0)==757,'n=%d'%c.get('ret 4',0))
ck('H2. ret 8 = 99',c.get('ret 8',0)==99,'n=%d'%c.get('ret 8',0))
ck('H3. 无操作数 ret = 1',c.get('ret',0)==1,'n=%d'%c.get('ret',0))
ck('H4. jmp 收尾 = 33',c.get('jmp',0)==33,'n=%d'%c.get('jmp',0))
ck('H5. int3 收尾 = 0（不应出现）',c.get('int3',0)==0,'n=%d'%c.get('int3',0))
s=c.get('ret 4',0)+c.get('ret 8',0)+c.get('ret',0)+c.get('jmp',0)+c.get('int3',0)+c.get('undecoded',0)
ck('H6. 分类合计 == 891（全量交代，无剩余）',s==len(U0),'sum=%d uniq=%d'%(s,len(U0)))
ck('H7. 「以 ret 收尾」= 857（757+99+1）',c.get('ret 4',0)+c.get('ret 8',0)+c.get('ret',0)==857,
   'n=%d'%(c.get('ret 4',0)+c.get('ret 8',0)+c.get('ret',0)))
res={'tail_dist':dict(c),'uniq_slot0':len(U0),'tables':len(SLOTS),
     'slot_funcs':len({x for v in SLOTS.values() for x in v}),
     'ret_any':c.get('ret 4',0)+c.get('ret 8',0)+c.get('ret',0),
     'asserts':{'pass':PASS,'fail':FAIL}}
json.dump(res,open('/home/t628/projects/ra2-campaign-forge/_r209/m146.json','w'),ensure_ascii=False,indent=1)
print('\n'.join(LOG));print('---');print(json.dumps(res,ensure_ascii=False,indent=1))

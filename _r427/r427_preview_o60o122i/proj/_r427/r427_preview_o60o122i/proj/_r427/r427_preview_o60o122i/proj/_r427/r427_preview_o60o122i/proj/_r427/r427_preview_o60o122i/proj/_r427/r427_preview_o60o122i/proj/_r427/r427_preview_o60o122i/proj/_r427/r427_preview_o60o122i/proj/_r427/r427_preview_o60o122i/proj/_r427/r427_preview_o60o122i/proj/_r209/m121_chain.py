# -*- coding: utf-8 -*-
"""R209-s14 m121：主会话独立复算
(1) 稳健线性扫描（分块 + 失步按 1 字节重同步）建全 .text call 图
(2) ftol 0x7c5f00 全量调用点数 + 16 消费者中有几个调用它（复核「13」）
(3) 12 个消费者入口的直接调用者 + 一级归属（vtable 槽 / 非虚）
(4) MSVC RTTI CompleteObjectLocator 普查 → 类名映射
全程 disasm_lite；仅命中地址 detail(count=1)。
"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
lite=Cs(CS_ARCH_X86,CS_MODE_32)
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
def r2o(a): return P.r2o(a)
def dw(a): return P.dw(a)
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']

# ---------- (1) 稳健线性扫描 ----------
calls=[]
ntot=0; resync=0
CH=64*1024
pos=TLO
while pos<THI:
    cend=min(pos+CH,THI)
    p=pos
    while p<cend:
        last=p; got=False
        for a,sz,mn,ops in lite.disasm_lite(RAW[r2o(p):r2o(cend)],p):
            got=True; last=a+sz; ntot+=1
            if mn=='call' and ops.startswith('0x'):
                calls.append((a,int(ops,16)))
        if not got:
            p+=1; resync+=1
        else:
            if last>=cend: p=cend
            else: p=last+1; resync+=1
    pos=cend
calls=sorted(set(calls))
ck('A1 扫描指令数 >= 1,100,000', ntot>=1100000, 'n=%d resync=%d'%(ntot,resync))
ck('A2 call 站点数 >= 60000', len(calls)>=60000, 'n=%d'%len(calls))
callers={}
for s,t in calls: callers.setdefault(t,[]).append(s)

# 原始 E8 字节统计做对照（不受解码影响）
tb=RAW[r2o(TLO):r2o(THI)]
ne8=tb.count(b'\xe8')
ck('A3 原始 E8 字节数 >= 80000', ne8>=80000, 'n=%d'%ne8)

# ---------- (2) ftol ----------
FTOL=0x7c5f00
def body(a,limit=600):
    out=[];cur=a
    for _ in range(limit):
        ins=next(det.disasm(RAW[r2o(cur):r2o(cur)+16],cur,count=1),None)
        if not ins: break
        out.append(ins)
        if ins.mnemonic.startswith('ret'): break
        cur+=ins.size
    return out
fb=body(FTOL)
ck('B1 ftol 本体 12 条 / 38 B', len(fb)==12 and sum(i.size for i in fb)==38, 'n=%d sz=%d'%(len(fb),sum(i.size for i in fb)))
ftol_sites=callers.get(FTOL,[])
CONS16=[0x4cac40,0x4cb060,0x4cacb0,0x4cb150,0x4cad00,0x4cb1a0,0x4cad50,0x4cb320,
        0x4cad80,0x4cb260,0x4cadb0,0x4cb290,0x4caf20,0x4cb0e0,0x4cb200,0x4cb2c0]
# 16 消费者函数体内是否含 call ftol
cons_ftol={}
for f in CONS16:
    b=body(f)
    n=sum(1 for i in b if i.mnemonic=='call' and i.operands and i.operands[0].type==2 and i.operands[0].imm==FTOL)
    cons_ftol[hex(f)]={'n_call_ftol':n,'n_insn':len(b),'sz':sum(i.size for i in b)}
n_with=sum(1 for v in cons_ftol.values() if v['n_call_ftol']>0)
ck('B2 16 消费者中调用 ftol 的函数数 == 13', n_with==13, 'n=%d'%n_with)

# ---------- (3) RTTI 普查 ----------
col=[]
o=RLO
while o<RHI-24:
    if struct.unpack_from('<I',RAW,r2o(o))[0]==1:
        td=dw(o+12); vt=dw(o+20)
        if td and P.where(td)=='.rdata' and vt:
            nm=P.cstr(td+8,240)
            if nm and nm[:3] in (b'.?A',b'.?V',b'.?U') and P.where(vt+4)=='.rdata':
                col.append({'col':o,'type':td,'vt':vt+4,'name':nm.decode('latin1')})
    o+=4
ck('C1 COL 条目数 >= 100', len(col)>=100, 'n=%d'%len(col))
vt2name={}
fn2slot={}
for c in col:
    vt2name[c['vt']]=c['name']
    p=c['vt']
    idx=0
    while p<RHI-4:
        v=dw(p)
        if v is None: break
        if TLO<=v<THI:
            fn2slot.setdefault(v,[]).append({'vt':hex(c['vt']),'idx':idx,'name':c['name']})
            p+=4; idx+=1
        elif v==0:
            p+=4; idx+=1
        else: break
ck('C2 vtable 槽函数数 >= 2000', len(fn2slot)>=2000, 'n=%d'%len(fn2slot))
# 正控：随便挑一个有 3+ 槽的 vtable 打印，人工可核
pc=[c for c in col if sum(1 for i in range(8) if (lambda v: v and TLO<=v<THI)(dw(c['vt']+4*i)))>=3]
ck('C3 存在 >=3 槽 vtable（正控）', len(pc)>0, 'n=%d'%len(pc))

# ---------- 函数归属：向后回溯 ret/int3 边界 ----------
def fn_start(site):
    """从 site 向前找最近的 CC/ret 之后的地址（粗口径），再校验该地址能被线性解码覆盖到 site"""
    p=site
    while p>TLO:
        # 退 1 字节看上一个字节是否为 ret opcode (c2/c3/cb/ca) 或 CC
        if RAW[r2o(p-1):r2o(p)] in (b'\xc3',b'\xcc') or RAW[r2o(p-2):r2o(p-1)]==b'\xc2':
            return p
        p-=1
    return TLO
TGT12=[0x4cac40,0x4cb060,0x4cacb0,0x4cb150,0x4cad00,0x4cb1a0,0x4cad50,0x4cb320,
       0x4cad80,0x4cb260,0x4cadb0,0x4cb290]
NAME12={0x4cac40:'sqrt_a',0x4cb060:'sqrt_b',0x4cacb0:'sin_a',0x4cb150:'sin_b',
        0x4cad00:'cos_a',0x4cb1a0:'cos_b',0x4cad50:'tan_a',0x4cb320:'tan_b',
        0x4cad80:'asin_a',0x4cb260:'asin_b',0x4cadb0:'acos_a',0x4cb290:'acos_b'}
rep={}
for t in TGT12:
    cs=callers.get(t,[])
    ent={}
    vt_hit=[]
    for s in cs:
        # 该站点是否落在某个 vtable 槽函数的入口上（即站点=槽函数入口）——不成立；改为归属
        if s in fn2slot: vt_hit.append({'site':hex(s),'slots':fn2slot[s]})
        ent[s]=None
    # 归属：site 所属函数 = fn2slot 中 <= site 且最大的槽入口，否则 fn_start
    owner={}
    for s in cs:
        cand=[f for f in fn2slot if f<=s and s-f<0x2000]
        if cand:
            f=max(cand)
            owner[hex(s)]={'owner':hex(f),'slots':fn2slot[f]}
        else:
            f=fn_start(s)
            owner[hex(s)]={'owner':hex(f),'slots':None}
    # 一级上溯：owner 函数被谁 call
    u1={}
    for k,v in owner.items():
        f=int(v['owner'],16)
        u1[k]={'up':[hex(x) for x in callers.get(f,[])][:20],'n_up':len(callers.get(f,[]))}
    # 所属类统计
    cls={}
    for k,v in owner.items():
        if v['slots']:
            for sl in v['slots']: cls[sl['name']]=cls.get(sl['name'],0)+1
        else: cls['<non-virtual>']=cls.get('<non-virtual>',0)+1
    rep[NAME12[t]]={'addr':hex(t),'n_callers':len(cs),'site_in_vtable':len(vt_hit),
                    'owner_sample':dict(list(owner.items())[:25]),'class_hist':cls}

ck('D1 12 个消费者入口全部有调用者', all(rep[NAME12[t]]['n_callers']>0 for t in TGT12),
   str({NAME12[t]:rep[NAME12[t]]['n_callers'] for t in TGT12}))

out={'A':{'insn':ntot,'resync':resync,'calls':len(calls),'e8_bytes':ne8},
     'B':{'ftol_sites_n':len(ftol_sites),'ftol_sites':[hex(x) for x in ftol_sites],
          'cons_ftol':cons_ftol,'n_with_ftol':n_with},
     'C':{'col_n':len(col),'slot_fns':len(fn2slot),'vt_n':len(vt2name),
          'sample_cols':[{'vt':hex(c['vt']),'name':c['name']} for c in col[:5]]},
     'D':rep,'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r209/m121.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG:
    if l.startswith('FAIL') or l.startswith('PASS A') or l.startswith('PASS B') or l.startswith('PASS C'):
        print(l)
print('--- ftol total sites:',len(ftol_sites))
print('--- consumers calling ftol:',n_with)
for k,v in cons_ftol.items(): print(' ',k,v)
print('--- 12 entries callers ---')
for t in TGT12:
    r=rep[NAME12[t]]
    print(NAME12[t],r['addr'],'n=',r['n_callers'],r['class_hist'])

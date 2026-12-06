# -*- coding: utf-8 -*-
"""R209-s14 m122：修正版
- VC6 RTTI：COL 无 signature 字段，pTypeDescriptor@+12（可在 .data），pClassDescriptor@+16；
  vtable 由 .rdata 中值 == COL 地址的槽回指得到（vt = slot + 4）。
- 调用图同时收 call 与 jmp（tail call）。
- 函数起点集 FS = 所有 call/jmp 目标 ∪ vtable 槽；站点归属 = max{f in FS : f <= site} 且体覆盖站点。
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
r2o=P.r2o; dw=P.dw
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']

# ---- 1. 线性扫描（call + jmp）----
calls=[];jumps=[];ntot=0
CH=64*1024; pos=TLO
while pos<THI:
    cend=min(pos+CH,THI); p=pos
    while p<cend:
        last=p; got=False
        for a,sz,mn,ops in lite.disasm_lite(RAW[r2o(p):r2o(cend)],p):
            got=True; last=a+sz; ntot+=1
            if ops.startswith('0x') and (mn=='call' or mn=='jmp'):
                t=int(ops,16)
                (calls if mn=='call' else jumps).append((a,t))
        p = cend if (not got or last>=cend) else last+1
    pos=cend
calls=sorted(set(calls)); jumps=sorted(set(jumps))
ck('A1 指令数>=1,390,000', ntot>=1390000, 'n=%d'%ntot)
ck('A2 call 站点>=68,000', len(calls)>=68000, 'n=%d'%len(calls))
ck('A3 jmp 站点>=10,000', len(jumps)>=10000, 'n=%d'%len(jumps))
edges=calls+jumps
callers={}
for s,t in edges: callers.setdefault(t,[]).append(('c' if (s,t) in set(calls) else 'j',s))
for k in callers: callers[k]=sorted(set(callers[k]))

# ---- 2. VC6 COL 普查 ----
cols=[]
o=RLO
while o<RHI-24:
    td=dw(o+12); cd=dw(o+16)
    if td and cd and P.where(td) in ('.data','.rdata') and P.where(cd)=='.rdata':
        nm=P.cstr(td+8,240)
        if nm and nm[:3] in (b'.?A',b'.?V',b'.?U'):
            cols.append({'col':o,'td':td,'cd':cd,'name':nm.decode('latin1')})
    o+=4
ck('C1 COL 条目>=200', len(cols)>=200, 'n=%d'%len(cols))
colset={c['col'] for c in cols}
colby={c['col']:c['name'] for c in cols}
fn2slot={}; vt_list=[]
o=RLO
while o<RHI-4:
    v=dw(o)
    if v in colset:
        vt=o+4
        name=colby[v]
        vt_list.append((vt,name))
        p=vt; idx=0
        while p<RHI-4:
            f=dw(p)
            if f is None: break
            if TLO<=f<THI:
                fn2slot.setdefault(f,[]).append({'vt':hex(vt),'idx':idx,'name':name}); p+=4; idx+=1
            elif f==0: p+=4; idx+=1
            else: break
    o+=4
ck('C2 vtable 数>=200', len(vt_list)>=200, 'n=%d'%len(vt_list))
ck('C3 vtable 槽函数数>=3000', len(fn2slot)>=3000, 'n=%d'%len(fn2slot))
# 正控：R209 已知 0x7ed500 = VectorClass<USubzoneTrackingStruct>
nm500=dict(vt_list).get(0x7ed500)
ck('C4 正控 0x7ed500 类名含 VectorClass', nm500 is not None and 'VectorClass' in nm500, str(nm500))
ck('C5 正控 0x7ed4a0 存在', 0x7ed4a0 in dict(vt_list), str(dict(vt_list).get(0x7ed4a0)))

# ---- 3. 站点归属 ----
FS=set(f for _,f in edges)|set(fn2slot)
FSS=sorted(FS)
import bisect
BODY={}
def body(a,limit=1500,maxb=6000):
    if a in BODY: return BODY[a]
    out=[];cur=a
    for _ in range(limit):
        ins=next(det.disasm(RAW[r2o(cur):r2o(cur)+16],cur,count=1),None)
        if not ins: break
        out.append(ins)
        if ins.mnemonic.startswith('ret') or ins.mnemonic=='jmp': break
        if cur+ins.size-a>maxb: break
        cur+=ins.size
    BODY[a]=out; return out
def owner(site):
    i=bisect.bisect_right(FSS,site)-1
    for k in range(i,max(-1,i-30),-1):
        f=FSS[k]
        b=body(f)
        if not b: continue
        lo=b[0].address; hi=b[-1].address+b[-1].size
        if lo<=site<hi:
            # 站点必须落在指令边界
            if any(x.address==site for x in b): return f
    return None

TGT12={0x4cac40:'sqrt_a',0x4cb060:'sqrt_b',0x4cacb0:'sin_a',0x4cb150:'sin_b',
       0x4cad00:'cos_a',0x4cb1a0:'cos_b',0x4cad50:'tan_a',0x4cb320:'tan_b',
       0x4cad80:'asin_a',0x4cb260:'asin_b',0x4cadb0:'acos_a',0x4cb290:'acos_b'}
rep={}
for t,nm in TGT12.items():
    es=callers.get(t,[])
    kinds={'c':0,'j':0}; own={}; nonvirt=0; unsolved=0
    for k,s in es:
        kinds[k]+=1
        f=owner(s)
        if f is None: unsolved+=1; continue
        own[f]=own.get(f,0)+1
    cls={}
    for f,c in own.items():
        if f in fn2slot:
            for sl in fn2slot[f]: cls[sl['name']]=cls.get(sl['name'],0)+c
        else: cls['<non-virtual>']=cls.get('<non-virtual>',0)+c
    rep[nm]={'addr':hex(t),'edges':len(es),'call':kinds['c'],'jmp':kinds['j'],
             'owners_n':len(own),'unsolved':unsolved,
             'class_hist':dict(sorted(cls.items(),key=lambda x:-x[1])[:12]),
             'owner_sample':[{'f':hex(f),'n':own[f],'cls':(fn2slot[f][0]['name'] if f in fn2slot else None),
                              'slot':(fn2slot[f][0]['idx'] if f in fn2slot else None)} for f in sorted(own,key=lambda x:-own[x])[:10]]}
ck('D1 12 消费者全部有边', all(rep[n]['edges']>0 for n in rep.values() and rep), str({k:v['edges'] for k,v in rep.items()}))
ck('D2 站点归属无解率 < 5%', all(v['unsolved']<=max(1,v['edges']//20) for v in rep.values()),
   str({k:v['unsolved'] for k,v in rep.items()}))

out={'A':{'insn':ntot,'call':len(calls),'jmp':len(jumps)},
     'C':{'cols':len(cols),'vtables':len(vt_list),'slot_fns':len(fn2slot),
          'sample':[(hex(v),n) for v,n in vt_list[:5]]},
     'D':rep,'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r209/m122.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG:
    if l.startswith('FAIL') or l.startswith('PASS C') or l.startswith('PASS D'): print(l)
print('--- 12 consumers ---')
for k,v in rep.items():
    print(k,v['addr'],'edges=%d(call %d/jmp %d)'%(v['edges'],v['call'],v['jmp']),'owners=%d'%v['owners_n'],v['class_hist'])
    for o_ in v['owner_sample'][:5]: print('    ',o_)

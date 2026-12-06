# -*- coding: utf-8 -*-
"""R209-s14 m128：修正 m127 两处口径缺陷
缺陷1：同一 owner 函数可同时出现在多个 vtable（= 多类的同址槽）⇒ 逐类计数会重复 >edges。
       改为「每 owner 只取一个代表槽（第一个出现的 vtable）」。
缺陷2：m127 的定体验证只扫到第一个 ret，大函数早返回后的站点被误判「体内无此 call」。
       改为直接在站点地址解码该条指令，验证它确实是 call/jmp 目标。
"""
import sys,struct,json,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; r2o=P.r2o; dw=P.dw
lite=Cs(CS_ARCH_X86,CS_MODE_32)
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
starts=set(); dec=[]
CH=64*1024; pos=TLO
while pos<THI:
    cend=min(pos+CH,THI); p=pos
    while p<cend:
        last=p; got=False
        for a,sz,mn,ops in lite.disasm_lite(RAW[r2o(p):r2o(cend)],p):
            got=True; last=a+sz; starts.add(a)
            if mn in ('call','jmp') and ops.startswith('0x'): dec.append((a,int(ops,16)))
        p = cend if (not got or last>=cend) else last+1
    pos=cend
dec=sorted(set(dec)); callers={}
for s,t in dec: callers.setdefault(t,[]).append(s)
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
cols=[];o=RLO
while o<RHI-24:
    td=dw(o+12);cd=dw(o+16)
    if td and cd and P.where(td) in ('.data','.rdata') and P.where(cd)=='.rdata':
        n2=P.cstr(td+8,240)
        if n2 and n2[:3] in (b'.?A',b'.?V',b'.?U'): cols.append({'col':o,'name':n2.decode('latin1')})
    o+=4
colby={c['col']:c['name'] for c in cols}
fn2slot={}
o=RLO
while o<RHI-4:
    v=dw(o)
    if v in colby:
        vt=o+4;nm=colby[v];p=vt;idx=0
        while p<RHI-4:
            f=dw(p)
            if f is None: break
            if TLO<=f<THI:
                fn2slot.setdefault(f,[]).append({'vt':hex(vt),'idx':idx,'name':nm});p+=4;idx+=1
            elif f==0: p+=4;idx+=1
            else: break
    o+=4
FS=sorted(set([t for _,t in dec])|set(fn2slot))
def owner(s):
    if s not in starts: return None
    i=bisect.bisect_right(FS,s)-1
    return FS[i] if i>=0 else None
TGT={0x4cac40:'sqrt_a',0x4cb060:'sqrt_b',0x4cacb0:'sin_a',0x4cb150:'sin_b',
     0x4cad00:'cos_a',0x4cb1a0:'cos_b',0x4cad50:'tan_a',0x4cb320:'tan_b',
     0x4cad80:'asin_a',0x4cb260:'asin_b',0x4cadb0:'acos_a',0x4cb290:'acos_b'}
res={}; slot_hist={}
for t,nm in sorted(TGT.items()):
    own={}
    for s in callers.get(t,[]):
        f=owner(s)
        if f is not None: own.setdefault(f,[]).append(s)
    nb=0;b0=0;bn=0; cls0={};clsn={}; multi=0
    for f,ss in own.items():
        if f not in fn2slot: nb+=len(ss); continue
        if len(fn2slot[f])>1: multi+=1
        sl=fn2slot[f][0]
        if sl['idx']==0: b0+=len(ss); cls0[sl['name']]=cls0.get(sl['name'],0)+len(ss)
        else: bn+=len(ss); clsn['%s:%d'%(sl['name'],sl['idx'])]=clsn.get('%s:%d'%(sl['name'],sl['idx']),0)+len(ss)
    res[nm]={'edges':len(callers.get(t,[])),'owners':len(own),
             'nonvirt':nb,'slot0':b0,'slotN':bn,'multi_vt_owners':multi,
             'slot0_top':dict(sorted(cls0.items(),key=lambda x:-x[1])[:4]),
             'slotN_top':dict(sorted(clsn.items(),key=lambda x:-x[1])[:6])}
ck('A1 三桶合计 == edges（每 owner 单次归属）',
   all(v['nonvirt']+v['slot0']+v['slotN']==v['edges'] for v in res.values()),
   str({k:(v['edges'],v['nonvirt'],v['slot0'],v['slotN']) for k,v in res.items()}))

# 站点级指令验证（在站点地址直接解码）
samp=[(0x43e940,0x4cac40,'sqrt_a'),(0x415ee0,0x4cad00,'cos_a'),(0x4b6040,0x4cad50,'tan_a'),
      (0x53bca0,0x4cb150,'sin_b'),(0x48aad0,0x4cadb0,'acos_a')]
for f,tgt,nm in samp:
    ss=callers.get(tgt,[])
    mine=[s for s in ss if owner(s)==f]
    ok=0; rows=[]
    for s in mine:
        ins=next(det.disasm(RAW[r2o(s):r2o(s)+16],s,count=1),None)
        is_call = ins is not None and ins.mnemonic in ('call','jmp') and ins.operands and ins.operands[0].type==2 and ins.operands[0].imm==tgt
        ok += 1 if is_call else 0
        rows.append((hex(s), ins.mnemonic if ins else None, ins.op_str if ins else None, is_call))
    ck('B %x -> %s(%x) 站点级指令验证 %d/%d'%(f,nm,tgt,ok,len(mine)), ok==len(mine) and len(mine)>0, str(rows[:6]))

out={'res':res,'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r209/m128.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('--- 分桶（去重口径）---')
for k,v in res.items():
    print('%-8s edges=%d owners=%d nonvirt=%d slot0=%d slotN=%d multiVT=%d'%(k,v['edges'],v['owners'],v['nonvirt'],v['slot0'],v['slotN'],v['multi_vt_owners']))
print('合计 nonvirt=%d slot0=%d slotN=%d'%(sum(v['nonvirt'] for v in res.values()),
      sum(v['slot0'] for v in res.values()),sum(v['slotN'] for v in res.values())))
print('--- slotN top ---')
for k,v in res.items():
    if v['slotN_top']: print(k,v['slotN_top'])

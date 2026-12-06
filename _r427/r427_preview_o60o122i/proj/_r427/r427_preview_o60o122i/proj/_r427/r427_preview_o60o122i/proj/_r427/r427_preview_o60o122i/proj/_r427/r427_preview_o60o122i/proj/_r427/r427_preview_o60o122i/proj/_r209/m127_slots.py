# -*- coding: utf-8 -*-
"""R209-s14 m127：虚槽归属的槽号分级复核（防「同一模板首槽被大量复用」造成类名虚高）
- 对 12 消费者的每条虚边，记 (类名, 槽号)；分 idx==0 与 idx>=1 两桶
- 抽查 3 个具体声明：0x43e940(BuildingClass:178)->sqrt_a、0x415ee0(AircraftClass:243)->cos_a、
  0x4b6040(DropPodLocomotionClass:17)->tan_a，逐个定体确认调用站点在体内且落在指令边界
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
fn2slot={};o=RLO
while o<RHI-4:
    v=dw(o)
    if v in colby:
        vt=o+4;nm=colby[v];p=vt;idx=0
        while p<RHI-4:
            f=dw(p)
            if f is None: break
            if TLO<=f<THI: fn2slot.setdefault(f,[]).append({'vt':hex(vt),'idx':idx,'name':nm});p+=4;idx+=1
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
res={}
for t,nm in sorted(TGT.items()):
    own={}
    for s in callers.get(t,[]):
        f=owner(s)
        if f is not None: own.setdefault(f,[]).append(s)
    slot0={};slotN={};nonv=0
    for f,ss in own.items():
        if f in fn2slot:
            for sl in fn2slot[f]:
                key=sl['name']
                if sl['idx']==0: slot0[key]=slot0.get(key,0)+len(ss)
                else: slotN['%s:%d'%(key,sl['idx'])]=slotN.get('%s:%d'%(key,sl['idx']),0)+len(ss)
        else: nonv+=len(ss)
    res[nm]={'edges':len(callers.get(t,[])),'owners':len(own),'nonvirt_edges':nonv,
             'slot0_edges':sum(slot0.values()),'slotN_edges':sum(slotN.values()),
             'slot0_top':dict(sorted(slot0.items(),key=lambda x:-x[1])[:5]),
             'slotN_top':dict(sorted(slotN.items(),key=lambda x:-x[1])[:6])}
# 硬断言：nonvirt + slot0 + slotN == edges
ck('A1 三桶合计 == edges', all(v['nonvirt_edges']+v['slot0_edges']+v['slotN_edges']==v['edges'] for v in res.values()),
   str({k:(v['edges'],v['nonvirt_edges'],v['slot0_edges'],v['slotN_edges']) for k,v in res.items()}))

# 抽查 3 条具名声明
def body(a,limit=4000,maxb=40000):
    out=[];cur=a
    for _ in range(limit):
        ins=next(det.disasm(RAW[r2o(cur):r2o(cur)+16],cur,count=1),None)
        if not ins: break
        out.append(ins)
        if ins.mnemonic.startswith('ret'): break
        if cur+ins.size-a>maxb: break
        cur+=ins.size
    return out
checks=[(0x43e940,0x4cac40,'sqrt_a'),(0x415ee0,0x4cad00,'cos_a'),(0x4b6040,0x4cad50,'tan_a')]
for f,tgt,nm in checks:
    b=body(f)
    sites=[i.address for i in b if i.mnemonic=='call' and i.operands and i.operands[0].type==2 and i.operands[0].imm==tgt]
    ck('B %x 体内确含 call %s(%x)'%(f,nm,tgt), len(sites)>0, 'sites=%s n_insn=%d sz=%d'%([hex(x) for x in sites],len(b),sum(i.size for i in b)))
    ck('B %x 体以 ret 结束'%f, bool(b) and b[-1].mnemonic.startswith('ret'), b[-1].mnemonic if b else 'none')

out={'res':res,'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r209/m127.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('--- 分桶 ---')
for k,v in res.items():
    print('%-8s edges=%d nonvirt=%d slot0=%d slotN=%d'%(k,v['edges'],v['nonvirt_edges'],v['slot0_edges'],v['slotN_edges']))
    if v['slotN_top']: print('    slotN',v['slotN_top'])
print('合计 slot0=%d slotN=%d nonvirt=%d'%(sum(v['slot0_edges'] for v in res.values()),
      sum(v['slotN_edges'] for v in res.values()),sum(v['nonvirt_edges'] for v in res.values())))

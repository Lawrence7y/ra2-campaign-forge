# -*- coding: utf-8 -*-
"""R209-s13 m89：本段裁决脚本
S1. 证伪 m87 的「data dword 引用 => 真函数入口」判据：0x4cace3/0x4caf64/0x4cb1e4 的
    "引用位置" 0x86f460/0x86f464/0x86f468 是否落在 0x8650bc 那条 16384 项 sqrt 表内，
    且这些 dword 是否逐项精确等于 QZR2 的 sqrt 定点公式（若是 => 引用纯属数值巧合）。
S2. 用填充段口径给出 0x4ca000..0x4cc400 簇的权威函数集，逐函数给出条数/跨度/x87 语义/
    表引用/直接 call 数/被 imm32 取址数（地址被 mov 进寄存器）。
S3. 证明 0x4cace3 是 0x4cacb0 体内一条 cmp 的中途字节（有前向跳转指向它）。
"""
import sys,struct,json,bisect,math
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
md=Cs(CS_ARCH_X86,CS_MODE_32); mdd=Cs(CS_ARCH_X86,CS_MODE_32); mdd.detail=True
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
tl=P.B['.text']['lo']; th=P.B['.text']['hi_file']
SQ,SQN=0x8650bc,16384
def f(va):
    o=P.r2o(va); return None if o is None else struct.unpack_from('<f',RAW,o)[0]
def sqv(i):
    base=1.0+i/8192.0 if i<8192 else 2.0+(i-8192)/4096.0
    return int(math.floor((math.sqrt(base)-1.0)*(2**23)))
# ---------- S1 ----------
SUS=[0x4cace3,0x4caf64,0x4cb1e4]
allin=True; det=[]
for t in SUS:
    locs=[];pat=struct.pack('<I',t);lo,hi=P.B['.data']['lo'],P.B['.data']['hi_file']
    o0=P.r2o(lo);o1=P.r2o(hi-1)+1;q=o0
    while True:
        q=RAW.find(pat,q,o1)
        if q<0: break
        locs.append(lo+(q-o0)); q+=1
    ins=[(x, SQ<=x<SQ+4*SQN) for x in locs]
    det.append('%08x refs=%s'%(t,[(hex(x),i) for x,i in ins]))
    if not all(i for _,i in ins): allin=False
LOG.append('S1 引用位置落在 sqrt 表内: '+ ' | '.join(det))
ck('S1a.all_refs_inside_sqrt_table',allin,'%s'%allin)
# 表值逐项等于公式（抽查引用点所在下标 ±8，以及全表头尾样本）
ok=0;tot=0
for t in SUS:
    for a in range(0x86f450,0x86f480,4):
        v=P.dw(a); i=(a-SQ)//4; tot+=1
        if v==sqv(i): ok+=1
ck('S1b.values_match_sqrt_formula',ok==tot,'%d/%d'%(ok,tot))
# 全表口径复核（QZR2 复算）
okall=sum(1 for i in range(SQN) if P.dw(SQ+4*i)==sqv(i))
ck('S1c.full_table_16384',okall==SQN,'%d/%d'%(okall,SQN))
# 反控：若把公式改成 round 口径，非零项数
badr=sum(1 for i in range(SQN) if P.dw(SQ+4*i)!=int(round((math.sqrt(1.0+i/8192.0 if i<8192 else 2.0+(i-8192)/4096.0)-1)*(2**23))))
ck('S1d.round_negctl',badr>0,'round 口径非零 %d 项'%badr)
# ---------- S2 ----------
LO,HI=0x4ca000,0x4cc400
runs=[];a=LO
while a<HI:
    if RAW[P.r2o(a)] in (0xCC,0x90):
        s=a
        while a<HI and RAW[P.r2o(a)] in (0xCC,0x90): a+=1
        if a-s>=2: runs.append((s,a))
    else: a+=1
starts=[LO]+[e for s,e in runs]
starts=sorted(set(x for x in starts if x not in {s for s,_ in runs}))
REFS=json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m81.json'))['refs']
sites=sorted((int(s,16),k) for k,v in REFS.items() for s in v)
own={}
for s,k in sites:
    o=starts[bisect.bisect_right(starts,s)-1]; own.setdefault(o,[]).append((s,k))
ck('S2a.owners_15',len(own)==15,'%d'%len(own))
# 全 .text 单遍：直接 call 计数 + imm32 取址
callcnt={}; addrload={}
CH=64*1024; va=tl
while va<th:
    end=min(va+CH,th)
    for ins in md.disasm_lite(RAW[P.r2o(va):P.r2o(end-1)+1],va):
        if ins[2]=='call' and ins[3].startswith('0x'):
            t=int(ins[3],16); callcnt[t]=callcnt.get(t,0)+1
        if ins[2] in ('mov','push','lea') and ins[3].startswith('0x'):
            t=int(ins[3],16); addrload[t]=addrload.get(t,0)+1
    va=end
def body(start,limit=0x600):
    seen=set();order=[];work=[start]
    while work and len(order)<400:
        a=work.pop(0)
        if a in seen or not(tl<=a<th): continue
        if a!=start and a in {s for s,_ in runs}: continue
        ins=next(mdd.disasm(RAW[P.r2o(a):P.r2o(a)+15],a,count=1),None)
        if ins is None: continue
        seen.add(a);order.append(ins)
        m=ins.mnemonic
        if m in ('ret','retf'): continue
        if m=='jmp':
            if ins.operands and ins.operands[0].type==2: work.append(ins.operands[0].imm)
            continue
        if (m.startswith('j') or m=='loop') and ins.operands and ins.operands[0].type==2:
            work.append(ins.operands[0].imm)
        work.append(a+ins.size)
    order.sort(key=lambda i:i.address);return order
LOG.append('S2 权威函数集（填充段口径）:')
res={}
for o in sorted(own):
    b=body(o)
    x87=sorted({i.mnemonic for i in b if i.mnemonic.startswith('f') and i.mnemonic not in ('fnstsw',)})
    nbytes=(b[-1].address+b[-1].size-o) if b else 0
    res[o]={'n':len(b),'bytes':nbytes,'x87':x87,'calls':callcnt.get(o,0),
            'addrload':addrload.get(o,0),'refs':[(hex(s),k) for s,k in own[o]]}
    LOG.append('  %08x 条=%-3d 跨度=%-3d x87=%-32s 表=%-26s call=%-3d 取址=%-3d'%(
        o,len(b),nbytes,','.join(x87),','.join(k for s,k in own[o]),
        callcnt.get(o,0),addrload.get(o,0)))
ck('S2b.bytes_sum',sum(v['bytes'] for v in res.values())>800,'%d B'%sum(v['bytes'] for v in res.values()))
# ---------- S3 ----------
# 0x4cace3 是否被 0x4cacb0 体内的跳转指向
b0=body(0x4cacb0)
tg=[i.address for i in b0 if i.operands and i.operands[0].type==2 and i.operands[0].imm==0x4cace3]
ck('S3a.jump_into_4cace3',len(tg)>0,'%s'%[hex(x) for x in tg])
ck('S3b.4cace3_bytes_is_cmp',RAW[P.r2o(0x4cace3):P.r2o(0x4cace3)+5]==bytes.fromhex('3dff1f0000'),
   RAW[P.r2o(0x4cace3):P.r2o(0x4cace3)+8].hex(' '))
# 反控：真入口 0x4cad00 无任何跳转指向前半字节
ck('S3c.negctl_realentry',0x4cad00 not in [i.operands[0].imm for i in b0 if i.operands and i.operands[0].type==2],
   '0x4cad00 不是 0x4cacb0 的跳转目标')
json.dump({'sus':det,'owners':{('%08x'%k):v for k,v in res.items()},'sqrt_ok':okall},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m89.json','w'),indent=1,default=str)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m89.out','w').write(t);print(t)

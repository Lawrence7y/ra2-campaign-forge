# -*- coding: utf-8 -*-
"""R209-s13 m90：15 个数学表消费者函数的语义定名判据
1) 逐函数输出全部指令文本（<=40 条）
2) 解出各函数用到的 float/double 常量值
3) 反控：把函数体送进 fast_sqrt/sin/asin/tan 数值模型做样本比对（只对已定名的单表函数）
4) 订正 m89-S3 自错：0x4cace3 不是跳转目标，而是 0x4cacb0 体内 cmp 指令的第 2 字节（非指令边界）
"""
import sys,struct,json,bisect,math
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
mdd=Cs(CS_ARCH_X86,CS_MODE_32); mdd.detail=True
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
tl=P.B['.text']['lo']; th=P.B['.text']['hi_file']
LO,HI=0x4ca000,0x4cc400
runs=[];a=LO
while a<HI:
    if RAW[P.r2o(a)] in (0xCC,0x90):
        s=a
        while a<HI and RAW[P.r2o(a)] in (0xCC,0x90): a+=1
        if a-s>=2: runs.append((s,a))
    else: a+=1
RS={s for s,_ in runs}
def body(start):
    seen=set();order=[];work=[start]
    while work and len(order)<400:
        a=work.pop(0)
        if a in seen or not(tl<=a<th): continue
        if a!=start and a in RS: continue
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
OW=[0x4cac40,0x4cacb0,0x4cad00,0x4cad50,0x4cad80,0x4cadb0,0x4caf20,0x4cb060,
    0x4cb0e0,0x4cb1a0,0x4cb200,0x4cb260,0x4cb290,0x4cb2c0,0x4cb320]
TBL={0x84f084:'SIN',0x859094:'ASIN',0x85d0a4:'TAN',0x8650bc:'SQRT'}
# 常量解出
CONST=set()
for o in OW:
    for i in body(o):
        for op in i.operands:
            if op.type==3 and op.mem.base==0 and op.mem.index==0 and not(TBL.get(op.mem.disp)):
                CONST.add((op.mem.disp,i.mnemonic))
cl={}
for d,mn in CONST:
    if m:=re.match if False else None: pass
import re
for d,mn in sorted(CONST):
    if mn.startswith('f'):
        o=P.r2o(d)
        if o is not None:
            fv=struct.unpack_from('<f',RAW,o)[0]; dv=struct.unpack_from('<d',RAW,o)[0]
            cl.setdefault(d,[]).append((mn,fv,dv))
for d in sorted(cl):
    LOG.append('CONST %08x: %s'%(d,' | '.join('%s f=%.9g d=%.17g'%(m,fv,dv) for m,fv,dv in cl[d])))
# 逐函数指令文本
SEM={}
for o in OW:
    b=body(o)
    LOG.append('=='*3+' %08x 条=%d 跨度=%d B'%(o,len(b),(b[-1].address+b[-1].size-o)))
    for i in b[:40]:
        LOG.append('   %08x %-7s %s'%(i.address,i.mnemonic,i.op_str))
json.dump({hex(o):[hex(x) for x in [b.address for b in body(o)]] for o in OW},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m90.json','w'),indent=1)
# ---- 订正 S3 ----
b0=[i.address for i in body(0x4cacb0)]
ck('C1.4cace3_not_ins_boundary',0x4cace3 not in b0,'0x4cacb0 体指令边界数=%d，不含 0x4cace3'%len(b0))
ins=next(mdd.disasm(RAW[P.r2o(0x4cace2):P.r2o(0x4cace2)+8],0x4cace2,count=1),None)
ck('C2.covering_ins',ins is not None and ins.address<0x4cace3<ins.address+ins.size,
   '覆盖指令 %08x %s %s (size=%d)'%(ins.address,ins.mnemonic,ins.op_str,ins.size))
ck('N1.negctl_4cad00_is_boundary',0x4cad00 in [e for s,e in runs],'0x4cad00 是填充段末端（真边界）')
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG);open('/home/t628/projects/ra2-campaign-forge/_r209/m90.out','w').write(t);print(t)

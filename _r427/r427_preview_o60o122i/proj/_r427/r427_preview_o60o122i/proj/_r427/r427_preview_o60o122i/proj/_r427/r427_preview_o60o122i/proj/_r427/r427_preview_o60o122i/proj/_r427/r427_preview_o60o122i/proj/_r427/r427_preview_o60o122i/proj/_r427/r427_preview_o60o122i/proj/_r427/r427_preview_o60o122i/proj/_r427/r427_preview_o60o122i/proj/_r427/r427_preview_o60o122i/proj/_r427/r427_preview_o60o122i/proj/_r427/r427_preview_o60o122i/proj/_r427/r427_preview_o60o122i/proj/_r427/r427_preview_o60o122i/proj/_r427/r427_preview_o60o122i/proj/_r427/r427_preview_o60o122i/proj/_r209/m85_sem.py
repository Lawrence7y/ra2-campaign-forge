# -*- coding: utf-8 -*-
"""R209-s13 m85：9 个表消费者函数的语义定体（回答上段未取得项②）
用 m83 的真入口集给出 owner，逐函数 CFG 定体并输出指令文本，据 x87 指令判语义。"""
import sys,struct,json,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
tl=P.B['.text']['lo']; th=P.B['.text']['hi_file']
def body(start,maxn=300,maxa=2000):
    seen=set(); order=[]; work=[start]
    while work and len(order)<maxn:
        a=work.pop(0)
        if a in seen or not (tl<=a<th): continue
        o=P.r2o(a)
        ins=next(md.disasm(RAW[o:o+15],a,count=1),None)
        if ins is None: continue
        seen.add(a); order.append(ins)
        m=ins.mnemonic
        if m in ('ret','retf'): continue
        if m=='jmp':
            if ins.operands and ins.operands[0].type==2: work.append(ins.operands[0].imm)
            continue
        if m.startswith('j') or m=='loop':
            if ins.operands and ins.operands[0].type==2: work.append(ins.operands[0].imm)
        work.append(a+ins.size)
    order.sort(key=lambda i:i.address); return order
OWN=[0x4cac40,0x4cace3,0x4cad00,0x4cad50,0x4cad80,0x4cadb0,0x4caf64,0x4cb150,0x4cb1e4]
TBLNAME={0x84f084:'SIN',0x859094:'ASIN',0x85d0a4:'TAN',0x8650bc:'SQRT'}
out=[]
for o in OWN:
    b=body(o)
    x87=[i.mnemonic for i in b if i.mnemonic.startswith('f')]
    tbl=[]
    for i in b:
        if i.mnemonic in ('fld','fst','fstp','fstp','fadd','fsub','fmul','fdiv','fild'):
            for op in i.operands:
                if op.type==3 and op.mem.base==0 and op.mem.index==0:
                    d=op.mem.disp
                    if d in TBLNAME: tbl.append((TBLNAME[d],i.address))
    out.append('== %08x  条数=%d 跨度=%d B  x87=%s  表=%s'%(
        o,len(b),(b[-1].address+b[-1].size-o) if b else 0,
        ','.join(sorted(set(x87))),tbl))
    for i in b[:60]:
        out.append('   %08x  %-7s %s'%(i.address,i.mnemonic,i.op_str))
# 反控 1：0x4caf20（上段幂等重建器）的真实归属
ENT=[int(x,16) for x in json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m83.json'))['owners'].keys() if x!='None']
ENT=sorted(ENT)
def owner(s):
    i=bisect.bisect_right(ENT,s)-1; return ENT[i] if i>=0 else None
out.append('== 反控：0x4caf20 owner -> %s'%(hex(owner(0x4caf20)) if owner(0x4caf20) else 'None'))
# 反控 2：六个有直接调用的函数，其入口首字节是否为序言
for o in (0x4cac40,0x4cad00,0x4cad50,0x4cad80,0x4cadb0,0x4cb150):
    out.append('   首 8 字节 %08x = %s'%(o,RAW[P.r2o(o):P.r2o(o)+8].hex(' ')))
t='\n'.join(out)
open('/home/t628/projects/ra2-campaign-forge/_r209/m85.out','w').write(t)
print(t)

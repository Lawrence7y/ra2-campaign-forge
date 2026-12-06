# -*- coding: utf-8 -*-
"""R209-s13 m84：0x812000..0x815dbc 表的注册例程 0x7cbed3 定体 + 其写入的全局
上段 QZR8 只给出「三条 push + call 0x7cbed3」的调用面，本脚本定 0x7cbed3 本体：
入口指令 / 指令数 / 是否写全局 / 写的全局地址 / 调用它的全部站点。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
mdd=Cs(CS_ARCH_X86,CS_MODE_32); mdd.detail=True
tl=P.B['.text']['lo']; th=P.B['.text']['hi_file']
def body(start,maxb=1200):
    """CFG 覆盖式定体：BFS 后继，遇 ret/jmp 出边停止"""
    done={}; work=[start]; order=[]
    while work and len(done)<maxb:
        a=work.pop(0)
        if a in done: continue
        o=P.r2o(a)
        if o is None: continue
        ins=next(mdd.disasm(RAW[o:o+15],a,count=1),None)
        if ins is None: continue
        done[a]=ins; order.append(ins)
        m=ins.mnemonic
        if m in ('ret','retf'): continue
        for g in ins.groups:
            pass
        # 后继
        if m=='jmp':
            if ins.operands and ins.operands[0].type==2: work.append(ins.operands[0].imm)
            continue
        if m.startswith('j') or m=='loop':
            if ins.operands and ins.operands[0].type==2: work.append(ins.operands[0].imm)
        work.append(ins.address+ins.size)
    order.sort(key=lambda i:i.address)
    return order
b=body(0x7cbed3,400)
ck('R1.body_nonempty',len(b)>10,'%d 条'%len(b))
LOG.append('0x7cbed3 定体 %d 条 / 跨度 %d B (末 0x%x)'%(len(b),b[-1].address+b[-1].size-0x7cbed3,b[-1].address))
for i in b[:40]: LOG.append('  %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
# 写全局识别：mov [imm32], reg / mov [imm32], imm
writes=[]
for i in b:
    if i.mnemonic=='mov' and i.operands and i.operands[0].type==3:  # mem
        mem=i.operands[0].mem
        if mem.base==0 and mem.index==0:
            writes.append((i.address,mem.disp,i.size))
ck('R2.writes_globals',len(writes)>0,'%s'%[(hex(a),hex(d)) for a,d,_ in writes])
print_time=[]
json.dump({'n':len(b),'span':b[-1].address+b[-1].size-0x7cbed3,
  'writes':[(hex(a),hex(d)) for a,d,_ in writes],
  'ins':[(hex(i.address),i.mnemonic,i.op_str) for i in b]},
  open('/home/t628/projects/ra2-campaign-forge/_r209/m84.json','w'),indent=1)
LOG.append('PASS=%d FAIL=%d'%(PASS,FAIL))
t='\n'.join(LOG); open('/home/t628/projects/ra2-campaign-forge/_r209/m84.out','w').write(t); print(t)

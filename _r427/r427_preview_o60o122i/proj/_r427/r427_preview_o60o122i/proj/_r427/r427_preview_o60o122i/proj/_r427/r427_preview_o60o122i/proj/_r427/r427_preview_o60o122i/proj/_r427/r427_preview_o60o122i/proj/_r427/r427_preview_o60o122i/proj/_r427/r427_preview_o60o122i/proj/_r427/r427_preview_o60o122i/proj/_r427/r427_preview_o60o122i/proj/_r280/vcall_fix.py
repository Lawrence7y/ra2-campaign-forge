# -*- coding: utf-8 -*-
"""R280 m36: 修正 m34 的误标 —— mov reg,[mem] 必须清除该 reg 的 this 污点（标 FOREIGN）。
判据：0x41b6f1 的 call [eax+0x2c] 中 eax 来自 mov eax,[edi] 且 edi 来自 call 返回值，
      故该调用是对另一对象的虚调用，槽号 0x2c/4=11，不得记为本对象槽 81。
反控：修正后本对象虚调用应恰为 0x41b6de 槽 97 与 0x41b7f0 槽 254（2 条），与子代理卡 A 一致。"""
import sys
sys.path.insert(0,'_r279')
from common import B,sec_of,dw
from capstone import *
from capstone.x86 import X86_OP_REG,X86_OP_MEM,X86_REG_ESP
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
MAIN=0x7e22a4; OFF=1728
def slots(vt,lim=4000):
    o=[]
    while len(o)<lim:
        v=dw(vt+4*len(o))
        if v is None or sec_of(v)[0]!='.text': break
        o.append(v)
    return o
MS=slots(MAIN)
F6=[0x41b6a0,0x41b760,0x41b7d0,0x41b7f0,0x41b840,0x41b860]
P=[]
def p(*a):
    s=' '.join(str(x) for x in a);print(s);P.append(s)
def insns(f,lim=8192):
    o=sec_of(f)[1]; code=B[o:o+lim]; out=[]
    for i in md.disasm(code,f):
        out.append(i)
        if i.mnemonic.startswith('ret'): break
        if i.mnemonic=='int3' and len(out)>=2: out.pop(); break
    return out
def analyze(f):
    ins=insns(f); depth=0; taint={}; fields=[]; vc=[]; xobj=[]
    for i in ins:
        ops=i.operands
        if i.mnemonic=='push': depth+=1
        elif i.mnemonic=='pop': depth-=1
        elif i.mnemonic in ('add','sub') and ops and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_ESP:
            depth-=int(ops[1].imm)//4
        # 记录本指令执行前的污点（用于正确解释本指令的操作数）
        for op in ops:
            if op.type!=X86_OP_MEM: continue
            b=op.mem.base
            if b in taint:
                d=taint[b]+op.mem.disp
                if i.mnemonic in ('call','jmp'): vc.append((i.address,i.op_str,d,d+OFF))
                else: fields.append((i.address,i.mnemonic,i.op_str,d,d+OFF))
            elif b and b!=X86_REG_ESP:
                if i.mnemonic in ('call','jmp'): xobj.append((i.address,i.op_str))
        # 更新污点：任何写目的寄存器的指令
        if ops and ops[0].type==X86_OP_REG:
            r=ops[0].reg
            if i.mnemonic=='mov' and len(ops)==2 and ops[1].type==X86_OP_MEM \
               and ops[1].mem.base==X86_REG_ESP and ops[1].mem.index==0 and ops[1].mem.disp==4+4*depth:
                taint[r]=0
            elif i.mnemonic=='lea' and len(ops)==2 and ops[1].type==X86_OP_MEM \
                 and ops[1].mem.base in taint and ops[1].mem.index==0:
                taint[r]=taint[ops[1].mem.base]+ops[1].mem.disp
            elif i.mnemonic=='mov' and len(ops)==2 and ops[1].type==X86_OP_REG and ops[1].reg in taint:
                taint[r]=taint[ops[1].reg]
            else:
                taint.pop(r,None)          # 含 mov reg,[mem] / call 返回值 / xor 等 —— 一律 FOREIGN
    return ins,fields,vc,xobj
for f in F6:
    ins,fields,vc,xobj=analyze(f)
    end=ins[-1].address+ins[-1].size
    p('W0 %s len=%d 本对象字段 %d 本对象虚调用 %d 跨对象虚调用 %d'%(hex(f),end-f,len(fields),len(vc),len(xobj)))
    for a,o,d,fd in vc:
        sl=fd//4 if fd>=0 and fd%4==0 else None
        p('    vcall %s %s -> full +0x%x 槽=%s 主表目标=%s'%(hex(a),o,fd,sl,hex(MS[sl]) if (sl is not None and sl<len(MS)) else 'OOR'))
    for a,o in xobj: p('    跨对象 call %s %s（eax/其它来自内存加载或返回值，非本对象）'%(hex(a),o))
p('W1 汇总：本对象虚调用总数',sum(len(analyze(f)[2]) for f in F6))
open('_r280/vcall_fix.txt','w').write('\n'.join(P)+'\n')

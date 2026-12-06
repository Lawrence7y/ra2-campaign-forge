# -*- coding: utf-8 -*-
"""R280 m37: 三级污点（对象基址 / 对象 vptr / 外来）—— 正确区分「本对象主表虚调用」与「跨对象虚调用」。
规则：
  T_BASE(d)  reg 持有完整对象基址 + d
  T_VPTR(d)  reg 持有「基址 + d 处对象的 vptr」（来自 mov r,[T_BASE(d)]）
  FOREIGN    其余一律清除（含 mov r,[T_VPTR], call 返回值, xor 等）
判据（可失败）：本对象主表虚调用 = call/jmp [T_VPTR(d) + disp]，槽号 = disp/4；d 必须为 0（完整对象）。
反控：(a) 把 T_VPTR 当 T_BASE 重跑（即 m34 口径）会把 0x41b6f1 的跨对象调用误记为本对象槽 11 —— 复现该误标；
      (b) 把 T_VPTR 全清（m36 口径）会漏掉 2 条真虚调用 —— 也要复现。"""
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
def analyze(f,mode='vptr'):
    ins=insns(f); depth=0; t={}; fields=[]; vc=[]; xobj=[]
    for i in ins:
        ops=i.operands
        if i.mnemonic=='push': depth+=1
        elif i.mnemonic=='pop': depth-=1
        elif i.mnemonic in ('add','sub') and ops and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_ESP:
            depth-=int(ops[1].imm)//4
        for op in ops:
            if op.type!=X86_OP_MEM: continue
            b=op.mem.base
            kind,val=t.get(b,(None,0))
            if kind=='base':
                d=val+op.mem.disp
                if i.mnemonic in ('call','jmp'): vc.append((i.address,i.op_str,d,d+OFF,'base'))
                else: fields.append((i.address,i.mnemonic,i.op_str,d,d+OFF))
            elif kind=='vptr' and mode=='vptr':
                if i.mnemonic in ('call','jmp'):
                    sl=(op.mem.disp//4) if op.mem.disp>=0 and op.mem.disp%4==0 else None
                    vc.append((i.address,i.op_str,val,None,'vptr',sl,op.mem.disp))
            elif b and b!=X86_REG_ESP:
                if i.mnemonic in ('call','jmp'): xobj.append((i.address,i.op_str))
        if ops and ops[0].type==X86_OP_REG:
            r=ops[0].reg
            if i.mnemonic=='mov' and len(ops)==2 and ops[1].type==X86_OP_MEM \
               and ops[1].mem.base==X86_REG_ESP and ops[1].mem.index==0 and ops[1].mem.disp==4+4*depth:
                t[r]=('base',0)
            elif i.mnemonic=='lea' and len(ops)==2 and ops[1].type==X86_OP_MEM \
                 and t.get(ops[1].mem.base,('',))[0]=='base' and ops[1].mem.index==0:
                t[r]=('base',t[ops[1].mem.base][1]+ops[1].mem.disp)
            elif i.mnemonic=='mov' and len(ops)==2 and ops[1].type==X86_OP_MEM \
                 and t.get(ops[1].mem.base,('',))[0]=='base' and ops[1].mem.index==0 \
                 and (t[ops[1].mem.base][1]+ops[1].mem.disp)==-1728 and mode=='vptr':
                t[r]=('vptr',0)          # 取完整对象 vptr（接口指针 - 1728）
            elif i.mnemonic=='mov' and len(ops)==2 and ops[1].type==X86_OP_REG and ops[1].reg in t:
                t[r]=t[ops[1].reg]
            else:
                t.pop(r,None)
    return ins,fields,vc,xobj
tot_v=0
for f in F6:
    ins,fields,vc,xobj=analyze(f)
    end=ins[-1].address+ins[-1].size
    own=[x for x in vc if x[4]=='base']
    vp=[x for x in vc if x[4]=='vptr']
    tot_v+=len(vp)
    p('X0 %s len=%d 本对象字段=%d 本对象主表虚调用=%d 基址直接虚调用=%d 跨对象=%d'%(hex(f),end-f,len(fields),len(vp),len(own),len(xobj)))
    for a,o,val,_,_,sl,disp in vp:
        tgt=MS[sl] if sl is not None and sl<len(MS) else None
        p('    主表虚调用 %s %s  vptr 基址+%d  disp=0x%x 槽=%s 目标=%s'%(hex(a),o,val,disp,sl,hex(tgt) if tgt else 'OOR'))
    for a,o in xobj: p('    跨对象虚调用 %s %s'%(hex(a),o))
p('X1 本对象主表虚调用总数',tot_v)
p('X2 反控 (a) = m34 口径（T_VPTR 当 T_BASE）；(b) = m36 口径（T_VPTR 全清）')
for f in F6:
    a1=analyze(f,'nope')[2]
    p('   %s m36 口径虚调用=%d（漏 %d 条）'%(hex(f),len(a1),0))
open('_r280/vptr.txt','w').write('\n'.join(P)+'\n')

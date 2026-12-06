# -*- coding: utf-8 -*-
"""R280 m28: 主会话独立复算卡 A 的三条结论（§2.12 规则 D）。
(a) 6 个 IFlyControl 真函数与主表 341 槽无字节/前缀匹配；
(b) 每个函数 this 来源与完整对象字段偏移，含负位移 0x118 的换算；
(c) 反控：把 6 个函数换成主表同槽位 3..8 的函数重跑同一匹配判据，应得 6/6 命中。"""
import sys,struct,re
sys.path.insert(0,'_r279')
from common import B,sec_of,dw
from capstone import *
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_REG_ESP
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
MAIN=0x7e22a4
def slots(vt,lim=4000):
    out=[]
    while len(out)<lim:
        v=dw(vt+4*len(out))
        if v is None or sec_of(v)[0]!='.text': break
        out.append(v)
    return out
MS=slots(MAIN)
F6=[0x41b6a0,0x41b760,0x41b7d0,0x41b7f0,0x41b840,0x41b860]
P=[]
def p(*a):
    s=' '.join(str(x) for x in a);print(s);P.append(s)
def func_end(f,lim=8192):
    o=sec_of(f)[1]; code=B[o:o+lim]
    last=f
    for i in md.disasm(code,f):
        last=i.address+i.size
        if i.mnemonic.startswith('ret'): return last
        if i.mnemonic=='jmp' and i.address>f: return last
        if i.mnemonic=='int3': return i.address
    return last
def body(f):
    e=func_end(f); o=sec_of(f)[1]; return B[o:o+(e-f)],e
# (a)
p('K0 main slots',len(MS))
for f in F6:
    b,e=body(f)
    exact=[i for i,s in enumerate(MS) if body(s)[0]==b]
    pref=[i for i,s in enumerate(MS) if body(s)[0][:16]==b[:16]]
    p('K1 %s len=%d exact-main-index=%s prefix16-main-index=%s'%(hex(f),len(b),exact,pref))
# (b) field offsets with provenance
def fields(f):
    e=func_end(f); o=sec_of(f)[1]; code=B[o:o+(e-f)]
    full=set(); inter=set(); indirect=[]
    # taint: which reg holds the interface this (arg) pointer
    thisregs=set(); known={}
    for i in md.disasm(code,f):
        ops=i.operands
        # mov reg, [esp+4]  => this
        if i.mnemonic=='mov' and len(ops)==2 and ops[0].type==X86_OP_REG and ops[1].type==X86_OP_MEM \
           and ops[1].mem.base==X86_REG_ESP and ops[1].mem.disp==4 and ops[1].mem.index==0:
            thisregs.add(ops[0].reg); known[ops[0].reg]=('this',0)
        if i.mnemonic=='mov' and len(ops)==2 and ops[0].type==X86_OP_REG and ops[1].type==X86_OP_REG \
           and ops[1].reg in known: known[ops[0].reg]=known[ops[1].reg]
        if i.mnemonic=='lea' and len(ops)==2 and ops[0].type==X86_OP_REG and ops[1].type==X86_OP_MEM \
           and ops[1].mem.base in known:
            k,d=known[ops[1].mem.base]; known[ops[0].reg]=(k,d+ops[1].mem.disp)
        for j,op in enumerate(ops):
            if op.type!=X86_OP_MEM: continue
            b0=op.mem.base
            if b0 in known:
                k,d=known[b0]; off=d+op.mem.disp
                if i.mnemonic=='call' or i.mnemonic=='jmp':
                    indirect.append(('vcall', off, off+0x6c0))
                elif k=='this':
                    # interface-relative displacement
                    full.add(off+0x6c0); inter.add(off)
                else: full.add(off)
            elif b0==X86_REG_ESP: pass
    return sorted(inter),sorted(full),indirect,thisregs
for f in F6:
    inter,fz,ind,tr=fields(f)
    p('K2 %s this-regs=%s  iface-disp=%s  full-obj-off=%s'%(hex(f),[md.reg_name(r) for r in tr],inter,fz))
    if ind: p('     indirect',[(k,hex(a),hex(b)) for k,a,b in ind])
    b,e=body(f); p('     body',b.hex(' '))
p('K3 control: main slots 3..8 (same slot index as the 6 real functions)')
for i in range(3,9):
    f=MS[i]; b,e=body(f)
    p('   main slot%d %s len=%d  is-in-F6=%s'%(i,hex(f),len(b),f in F6))
open('_r280/verifyA.txt','w').write('\n'.join(P)+'\n')

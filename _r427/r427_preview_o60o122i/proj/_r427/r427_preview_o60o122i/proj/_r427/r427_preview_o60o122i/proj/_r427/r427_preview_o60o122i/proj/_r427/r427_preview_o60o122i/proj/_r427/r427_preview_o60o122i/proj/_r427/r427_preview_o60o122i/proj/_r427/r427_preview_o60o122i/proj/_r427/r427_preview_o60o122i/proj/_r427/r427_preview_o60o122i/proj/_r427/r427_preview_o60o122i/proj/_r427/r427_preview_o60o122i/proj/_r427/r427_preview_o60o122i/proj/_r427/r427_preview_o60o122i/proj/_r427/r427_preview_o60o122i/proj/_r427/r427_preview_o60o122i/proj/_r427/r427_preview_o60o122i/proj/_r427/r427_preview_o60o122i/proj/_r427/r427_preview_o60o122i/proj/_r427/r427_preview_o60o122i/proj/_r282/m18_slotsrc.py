#!/usr/bin/env python3
# R282 main: does any code site (a) load the interface view pointer from [obj+8] / [obj+0xc] and then
# call through it, or (b) call slot0 of an already-loaded view pointer? Measure, don't guess.
# Pattern P1: mov reg,[base+8]  then within 2 insns  call/jmp [reg+0]
# Pattern P2: mov reg,[base+0xc] then within 2 insns call/jmp [reg+0]
# Controls: same scan for offset 0xd8 (common) and a bogus 0x5f5c.
import sys, collections
sys.path.insert(0,'_r279')
from common import B, sec_of
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_REG
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
tb=sec_of(0x401000)[1]; TSZ=0x3df38d; text=B[tb:tb+TSZ]

def scan(disps, label):
    res=collections.Counter(); samp=collections.defaultdict(list)
    pos=0
    while pos<TSZ:
        chunk=text[pos:pos+0x8000]
        pend=None  # (reg, disp, insn countdown)
        for ins in md.disasm(chunk,0x401000+pos):
            if pend:
                reg,d=pend
                if ins.mnemonic in ('call','jmp') and ins.operands and ins.operands[0].type==X86_OP_MEM:
                    m=ins.operands[0].mem
                    if m.base and ins.reg_name(m.base)==reg and m.disp==0:
                        res[d]+=1
                        if len(samp[d])<3: samp[d].append((ins.address,ins.mnemonic+' '+ins.op_str))
                        pend=None
                pend=None
            if ins.mnemonic=='mov' and len(ins.operands)==2 and ins.operands[0].type==X86_OP_REG and ins.operands[1].type==X86_OP_MEM:
                m=ins.operands[1].mem
                if m.base and m.index==0 and m.disp in disps:
                    pend=(ins.reg_name(ins.operands[0].reg), m.disp)
        pos+=0x8000
        del chunk
    print('=== %s ==='%label)
    for d in sorted(disps):
        print('  offset 0x%x : %d sites  %s'%(d,res.get(d,0),samp.get(d,[])))

scan({8,0xc,0x10,0xd8,0x5f5c},'P1/P2 load view ptr from [base+off] then call [reg+0]')

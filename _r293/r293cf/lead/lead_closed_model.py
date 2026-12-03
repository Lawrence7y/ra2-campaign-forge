#!/usr/bin/env python3
"""Independent Rule D check of closed ESP model for 0x5d7590 saved EDX slot."""
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_OP_MEM,CS_AC_READ
from capstone.x86 import X86_REG_ESP,X86_OP_IMM,X86_OP_REG
eb=open('ra2bench/gamemd.exe','rb').read();pe=pefile.PE(data=eb);ib=pe.OPTIONAL_HEADER.ImageBase
t=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0];base=t.VirtualAddress+ib;data=eb[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData]
md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
retN={0x4739f0:4,0x473c50:4,0x52ace0:0,0x7b4630:4,0x7b4620:0,0x7b46f0:0,0x5d89f0:8,0x734e60:8,0x525a10:8,0x526a30:4,0x526d90:12,0x528c00:16,0x431b80:0,0x43ae50:0,0x5256f0:0}
esp=0;events=[]
for ins in md.disasm(data[0x5d7590-base:0x5d7cc8-base],0x5d7590):
    m=ins.mnemonic
    for op in ins.operands:
        if op.type==CS_OP_MEM and op.mem.base==X86_REG_ESP:
            events.append((ins.address,ins.bytes.hex(),m,ins.op_str,'R' if op.access&CS_AC_READ else 'W',esp+op.mem.disp,esp))
    if m=='push': esp-=4
    elif m=='pop': esp+=4
    elif m in ('add','sub') and len(ins.operands)==2 and ins.operands[0].type==X86_OP_REG and ins.operands[0].reg==X86_REG_ESP and ins.operands[1].type==X86_OP_IMM:
        esp+=ins.operands[1].imm if m=='add' else -ins.operands[1].imm
    if m=='call' and len(ins.operands)==1 and ins.operands[0].type==X86_OP_IMM:
        esp+=retN.get(ins.operands[0].imm,0)
print('final_delta_no_indirect_pops',esp,'expected',-40,'=> indirect pops total',esp+40)
for addr in (0x5d759a,0x5d7655,0x5d79b5,0x5d79be,0x5d79d0,0x5d7b16,0x5d7bcc):
    ev=[e for e in events if e[0]==addr]
    print(hex(addr),[(e[1],e[3],e[4],e[5],e[6]) for e in ev])
slot=-176
acc=[e for e in events if e[5]==slot]
print('slot_minus176_accesses',[(hex(e[0]),e[1],e[4]) for e in acc])
print('writes',[hex(e[0]) for e in acc if e[4]=='W'],'reads',[hex(e[0]) for e in acc if e[4]=='R'])

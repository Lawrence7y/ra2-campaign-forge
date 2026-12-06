# -*- coding: utf-8 -*-
"""R209-s16 m159：0x414290 及其同伴 0x4142f0/0x414300 全函数体逐条反汇编 + HRESULT 定位"""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM
RAW=P.RAW; r2o=P.r2o; dw=P.dw
MD=Cs(CS_ARCH_X86,CS_MODE_32); MD.detail=True
def body(f,maxins=400):
    o=r2o(f); out=[]
    for i in MD.disasm(RAW[o:o+1200],f,count=maxins):
        out.append(i)
        if i.mnemonic.startswith('ret'): break
    return out
for va in (0x414290,0x4142f0,0x414300):
    b=body(va)
    print('==== %s  %d insns  bytes=%d  end=%s' % (hex(va),len(b),b[-1].address+b[-1].size-va,hex(b[-1].address+b[-1].size)))
    for i in b:
        imms=[hex(op.imm & 0xffffffff) for op in i.operands if op.type==X86_OP_IMM]
        print('  %08x  %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    print()
# 全 .text 中引用 0x414290 作为立即数或 jmp/call 目标的站点
import struct
lo=P.B['.text']['lo']; hi=P.B['.text']['hi_file']
print('=== data 指针指向 0x414290 ===')
hits=[]
for o in range(P.B['.rdata']['rawptr'], P.B['.rdata']['rawptr']+P.B['.rdata']['rawsize'],4):
    v=struct.unpack_from('<I',RAW,o)[0]
    if v==0x414290: hits.append(o)
print('rdata count', len(hits))

# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']
print('== entry body 0x7cd80f..0x7cd910 (linear, 抑制 OOM: 只 0x120 字节) ==')
for k in md.disasm(RAW[r2o(0x7cd80f):r2o(0x7cd80f)+0x120],0x7cd80f):
    print('   0x%08x %-20s %-7s %s'%(k.address,k.bytes.hex(),k.mnemonic,k.op_str))
print('== .data 0x815da0..0x815dc0 bytes ==',RAW[r2o(0x815da0):r2o(0x815dc0)].hex())
print('== 0x7ea55c value/section ==', hex(dw(0x7ea55c)), sec(0x7ea55c), sec(dw(0x7ea55c)))

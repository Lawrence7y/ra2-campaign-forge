# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']
def body(va,lim=24):
    o=r2o(va); out=[]
    for k in md.disasm(RAW[o:o+lim*8],va):
        out.append(k)
        if k.mnemonic=='ret': break
    return out
print('== 0x7c978a (registration sink) ==')
for k in body(0x7c978a,20): print('   0x%08x %-20s %-7s %s'%(k.address,k.bytes.hex(),k.mnemonic,k.op_str))
def rel(t):
    n0=r2o(T['lo']); n1=r2o(T['hi_file']); TLO=T['lo']; r=[]
    i=n0
    while i<n1-4:
        if RAW[i] in (0xe8,0xe9):
            rel_=struct.unpack_from('<i',RAW,i+1)[0]; va=TLO+(i-n0)
            if va+5+rel_==t: r.append((hex(va),'E8' if RAW[i]==0xe8 else 'E9'))
        i+=1
    return r
print('   0x7c978a rel32 callers count:',len(rel(0x7c978a)),rel(0x7c978a)[:8])
print('== 0x7539e0..0x753ae0 bytes ==')
print('  ',RAW[r2o(0x7539e0):r2o(0x753ae0)].hex())
print('== decode 0x7539d0..0x753ad0 ==')
for k in md.disasm(RAW[r2o(0x7539d0):r2o(0x753ae0)],0x7539d0):
    print('   0x%08x %-20s %-7s %s'%(k.address,k.bytes.hex(),k.mnemonic,k.op_str))
print('== 0x74f730 (ctor used by VersionClass init) head ==')
for k in md.disasm(RAW[r2o(0x74f730):r2o(0x74f730)+0x40],0x74f730):
    print('   0x%08x %-20s %-7s %s'%(k.address,k.bytes.hex(),k.mnemonic,k.op_str))
print('== 0xa8ece0 / 0x87f7e8 / 0x89a29c sections ==')
for a in (0xa8ece0,0x87f7e8,0x89a29c,0xa8e8c8,0xb2d928,0xb2d7f0):
    print('   0x%06x sec=%s r2o=%s'%(a,sec(a),r2o(a)))

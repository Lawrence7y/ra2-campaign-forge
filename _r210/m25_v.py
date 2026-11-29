# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
T=P.B['.text']
lo,hi=0x812004,0x815da4
ts=[dw(lo+4*k) for k in range((hi-lo)//4)]
for t in (0x40d190,0x4e7dc0,0x429200,0x4e7ce0,0x7cd8b4):
    print('0x%08x idx=%s'%(t, ts.index(t) if t in ts else 'NONE'))
print('== 0x87f7e8 imm dword sites by instruction form ==')
for pat,name in ((b'\xc7\x05','c705'),(b'\xa3','a3'),(b'\x89\x05','8905'),(b'\xb9','b9')):
    p=pat+struct.pack('<I',0x87f7e8); i=RAW.find(p); n=0; first=[]
    while i>=0:
        va=None
        for s in P.SECS:
            if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr']); break
        if va: n+=1; first.append(hex(va))
        i=RAW.find(p,i+1)
    print('  %-5s n=%d first=%s'%(name,n,first[:3]))
print('== 0x4e7dc0 disasm ==')
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
for k in md.disasm(RAW[r2o(0x4e7dc0):r2o(0x4e7dc0)+0x18],0x4e7dc0):
    print('   0x%08x %-20s %-7s %s'%(k.address,k.bytes.hex(),k.mnemonic,k.op_str))
print('== 0x753a30 / 0x753ab0 heads ==')
for a in (0x753a30,0x753ab0):
    for k in md.disasm(RAW[r2o(a):r2o(a)+0x10],a):
        print('   0x%08x %-20s %-7s %s'%(k.address,k.bytes.hex(),k.mnemonic,k.op_str))

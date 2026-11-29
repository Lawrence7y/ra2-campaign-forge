# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']
def show(va,n=14,lb=''):
    print('--- %s 0x%08x ---'%(lb,va))
    o=r2o(va)
    for k in md.disasm(RAW[o:o+n*8],va):
        print('   0x%08x %-20s %-7s %s'%(k.address,k.bytes.hex(),k.mnemonic,k.op_str))
print('raw 0x4e7db8..0x4e7e00:',RAW[r2o(0x4e7db8):r2o(0x4e7e00)].hex())
show(0x4e7db8,12,'around VersionClass installer')
show(0x4e7de0,4,'VersionClass installer')
print('== init table: is 0x4e7de0/0x753a3a/0x753aba present? ==')
lo,hi=0x812004,0x815da4
vals=set(dw(lo+4*k) for k in range((hi-lo)//4))
for t in (0x429200,0x4e7ce0,0x4e7de0,0x753a3a,0x753aba,0x4e7dd0):
    print('   0x%08x in table: %s'%(t,t in vals))
print('== who references 0x4e7de0 / 0x753a3a bytes-wise (E8/E9 rel32) ==')
def rel(t):
    n0=r2o(T['lo']); n1=r2o(T['hi_file']); TLO=T['lo']; r=[]
    i=n0
    while i<n1-4:
        if RAW[i] in (0xe8,0xe9):
            rel_=struct.unpack_from('<i',RAW,i+1)[0]; va=TLO+(i-n0)
            if va+5+rel_==t: r.append((hex(va),'E8' if RAW[i]==0xe8 else 'E9'))
        i+=1
    return r
for t in (0x4e7de0,0x753a3a,0x753aba):
    print('   0x%08x rel32: %s'%(t,rel(t)))
print('== 0x7539e0..0x753ae0 (Surface installers) ==')
print('raw:',RAW[r2o(0x7539e0):r2o(0x753ae0)].hex())
print('== CTOR table 0x815da8..0x815dbc ==')
for a in range(0x815da8,0x815dc0,4):
    v=dw(a); print('   0x%x -> 0x%08x'%(a,v or 0))
print('== 0x87beb8 (init hook) writer ==')
tgt=struct.pack('<I',0x87beb8); i=RAW.find(tgt); out=[]
while i>=0:
    for s in P.SECS:
        if s['rawptr']<=i<s['rawptr']+s['rawsize']: out.append(hex(s['lo']+(i-s['rawptr']))); break
    i=RAW.find(tgt,i+1)
print('   sites:',out[:10],'n=%d'%len(out))

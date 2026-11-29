# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def d(va,n=40):
    o=r2o(va); return list(md.disasm(RAW[o:o+n*8],va))[:n]
def show(va,lb,n=22):
    print('--- %s 0x%08x ---'%(lb,va))
    for i in d(va,n):
        print('   0x%08x %-20s %-7s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
show(0x42924c,'slot0 tail',20)
print("=== static init 0x4e7c80..0x4e7d30 ===")
o=r2o(0x4e7c80); print('  bytes:',RAW[o:o+0xb0].hex())
for i in d(0x4e7c80,36): print('   0x%08x %-22s %-7s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print("=== registration 0x6bc420 ===")
for i in d(0x6bc420,26): print('   0x%08x %-20s %-7s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print("=== 0xa8e8c8 raw dword sites ===")
hits=[]
buf=RAW
tgt=struct.pack('<I',0xa8e8c8)
i=buf.find(tgt)
while i>=0:
    va=None
    for s in P.SECS:
        if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr']); break
    hits.append((i,va))
    i=buf.find(tgt,i+1)
print('  n=%d'%len(hits),[(hex(h[0]),hex(h[1]) if h[1] else None) for h in hits])
print("=== dword 0x7ea564 raw sites ===")
tgt=struct.pack('<I',0x7ea564); i=buf.find(tgt); out=[]
while i>=0:
    va=None
    for s in P.SECS:
        if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr']); break
    out.append((hex(i),hex(va) if va else None)); i=buf.find(tgt,i+1)
print('  ',out)

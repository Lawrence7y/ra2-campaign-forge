# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print('=== strings 0x7f9790..0x7f9800 ===')
o=X.r2o(0x7f9790); print(repr(R[o:o+0x70]))
for a in (0x7f97a4,0x7f97ac,0x7f97b8,0x7f97c4,0x7f97d0,0x7f97dc,0x7f9858):
    print('  0x%x -> %r  (owner dword refs: '%(a,),end='')
    p=struct.pack('<I',a); hits=[]; i=0
    while True:
        i=R.find(p,i)
        if i<0: break
        hits.append(i); i+=1
    print([hex(x) for x in hits],')')
print('=== 0x7ce046 head 20 ===')
o=X.r2o(0x7ce046); n=0
for i in X.md_d.disasm(R[o:o+0x60],0x7ce046):
    print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str)); n+=1
    if n>16: break
print('=== 0x87c484..0x87c4cc again, with 0x87c4cc/0x87c4d0 ===')
o=X.r2o(0x87c484)
for k in range(20): print('  0x%x %08x'%(0x87c484+4*k,struct.unpack_from('<I',R,o+4*k)[0]))

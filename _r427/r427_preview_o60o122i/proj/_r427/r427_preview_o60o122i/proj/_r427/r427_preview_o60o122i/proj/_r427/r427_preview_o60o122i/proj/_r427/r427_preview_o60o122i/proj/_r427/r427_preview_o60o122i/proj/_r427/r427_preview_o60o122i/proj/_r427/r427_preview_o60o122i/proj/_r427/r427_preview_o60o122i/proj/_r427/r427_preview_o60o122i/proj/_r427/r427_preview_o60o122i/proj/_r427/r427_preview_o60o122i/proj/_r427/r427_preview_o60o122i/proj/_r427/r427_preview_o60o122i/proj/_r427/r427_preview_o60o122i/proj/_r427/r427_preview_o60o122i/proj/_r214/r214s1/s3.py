# -*- coding: utf-8 -*-
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
print('SECS sample:',X.SECS[0] if isinstance(X.SECS,list) else list(X.SECS.items())[0])
secs=X.SECS if isinstance(X.SECS,list) else list(X.SECS.values())
def off2va(off):
    for s in secs:
        rp=s.get('rawptr'); rs=s.get('rawsize'); lo=s.get('lo',s.get('va'))
        if rp is not None and rs and rp<=off<rp+rs: return lo+(off-rp)
    return None
for off in (0x3cde5b,0x3cdf91,0x3cdf7f,0x3cdb75,0x3cdf22,0x47c490,0x47c4c0):
    print(hex(off),'-> VA',hex(off2va(off)) if off2va(off) else None)
print('=== around 0x3cdf60 ===')
va=off2va(0x3cdf60); o=0x3cdf60
for i in X.md_d.disasm(R[o:o+0x50],va): print('%08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
print('=== around 0x3cde40 ===')
va=off2va(0x3cde40); o=0x3cde40
for i in X.md_d.disasm(R[o:o+0x40],va): print('%08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
print('=== 0x87c484 18 dwords ===')
o=X.r2o(0x87c484)
for k in range(18): print('  0x%x %08x'%(0x87c484+4*k,struct.unpack_from('<I',R,o+4*k)[0]))
print('=== mbcp_init call windows ===')
for c in (0x7d376f,0x7d3793,0x7d37bb):
    print('--',hex(c)); o=X.r2o(c-0x24)
    for i in X.md_d.disasm(R[o:o+0x28],c-0x24): print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))

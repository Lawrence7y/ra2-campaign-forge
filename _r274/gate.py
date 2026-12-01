import pefile,struct
from capstone import *
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False)
seg=d[pe.sections[0].PointerToRawData:pe.sections[0].PointerToRawData+pe.sections[0].SizeOfRawData]
md=Cs(CS_ARCH_X86,CS_MODE_32)
print('=== 0x1002ab33 (gate that decides whether 0x1000bb90 runs) head ===')
c=0
for i in md.disasm(seg[0x1002ab33-0x10001000:0x1002ab33-0x10001000+0x70],0x1002ab33):
    print('   %#010x %-24s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
    if c>25: break
print()
print('=== ddraw.dll sig occurrence context ===')
e=open('ra2bench/ddraw.dll','rb').read()
sig=bytes.fromhex('ffa3d72e39338d4a805cd498153fc28f')
i=e.find(sig)
print(' offset',hex(i))
for k in range(max(0,i-32),min(len(e),i+48),16):
    print('  %#08x %s |%s|'%(k,e[k:k+16].hex(' '),''.join(chr(c) if 32<=c<127 else '.' for c in e[k:k+16])))
print()
print('=== ddraw.dll .detour name occurrences ===')
j=0
while True:
    j=e.find(b'.detour',j)
    if j<0: break
    print('  off %#x ctx %s |%s|'%(j,e[j-8:j+16].hex(' '),''.join(chr(c) if 32<=c<127 else '.' for c in e[j-8:j+16])))
    j+=1

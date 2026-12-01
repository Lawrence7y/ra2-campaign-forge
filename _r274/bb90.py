import pefile,struct
from capstone import *
from collections import deque
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]; tva=ib+txt.VirtualAddress
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis(va,n,lim=120):
    c=0
    for i in md.disasm(seg[va-tva:va-tva+n], va):
        print('   %#010x %-24s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=lim: break
print('=== 0x1000bb90 (called from DllMain dispatcher) ===')
dis(0x1000bb90,0xa0)
print()
print('=== who calls 0x10025fc0 / 0x10025910 / 0x10026000 ===')
def callers(t):
    return [tva+i for i in range(len(seg)-5) if seg[i]==0xe8 and tva+i+5+struct.unpack_from('<i',seg,i+1)[0]==t]
for v in (0x10025fc0,0x10025910,0x10026000,0x10025f70,0x10025b30,0x10025c80,0x1002ad35):
    print('  %#x <- %s'%(v,[hex(x) for x in callers(v)]))

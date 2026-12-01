import pefile
from capstone import *
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
def off(va): return pe.get_offset_from_rva(va-ib)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis(va,n,label,lim=120):
    print('=== %s @ %#x ==='%(label,va)); c=0
    o=off(va)
    for i in md.disasm(d[o:o+n], va):
        print('  %#010x %-24s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=lim: break
dis(0x10001c00,0x120,'xwis.net consumer')
# find function prologue before

import pefile,struct
from capstone import *
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
def off(v): return pe.get_offset_from_rva(v)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis(rva,n,label,lim=80):
    print('--- %s RVA %#x ---'%(label,rva)); c=0
    for i in md.disasm(d[off(rva):off(rva)+n], ib+rva):
        print('   %#010x %-24s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=lim: break
dis(0x2a550,0x120,'CreateThread caller')

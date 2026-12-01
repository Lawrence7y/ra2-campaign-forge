import pefile,struct
from capstone import *
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]; tva=ib+txt.VirtualAddress
md=Cs(CS_ARCH_X86,CS_MODE_32)
def dis(lo,hi,lim=200):
    c=0
    for i in md.disasm(seg[lo-tva:hi-tva], lo):
        print('   %#010x %-24s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=lim: break
print('=== 0x10025d03 .. 0x10025f60 (rest of the manifest consumer) ===')
dis(0x10025d03,0x10025f60)

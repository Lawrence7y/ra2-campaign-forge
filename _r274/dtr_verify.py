import pefile,struct
from capstone import *
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]; tva=ib+txt.VirtualAddress
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis(va,n,lim=120):
    c=0
    for i in md.disasm(seg[va-tva:va-tva+n], va):
        print('   %#010x %-26s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=lim: break
print('=== XYR 0x10025a40 .. (Dtr manifest validation) ===')
dis(0x10025a40,0x120)
print()
print('=== same region in xwis.dll ===')
f=open('ra2bench/xwis.dll','rb').read(); p2=pefile.PE(data=f,fast_load=False)
t2=p2.sections[0]; seg2=f[t2.PointerToRawData:t2.PointerToRawData+t2.SizeOfRawData]; tv2=0x10001000
off=0x33033-0x400+0x1000
c=0
for i in md.disasm(seg2[off-0x40:off+0xe0], tv2+off-0x40):
    print('   %#010x %-26s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
    if c>60: break

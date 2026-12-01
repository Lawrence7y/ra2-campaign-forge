import pefile,struct
from capstone import *
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]; tva=ib+txt.VirtualAddress
md=Cs(CS_ARCH_X86,CS_MODE_32)
def dis(va,n,lim=80):
    c=0
    for i in md.disasm(seg[va-tva:va-tva+n], va):
        print('   %#010x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=lim: break
print('=== 0x10025fc0 .. 0x10026010 (manifest handoff) ===')
dis(0x10025fc0,0x50)
print()
print('=== 0x10026000 tail 0x10026120..0x100261a0 ===')
dis(0x10026120,0x80)
print()
print('=== constants used: 0x678, 0x40, 0x1c, 0x5c, 0x664, 0x10, 0x14, 0x18 ===')
print(' gamemd .detour manifest (RVA 0xb93000): 0x40 0x727444 0x25c0 0x25c0 0x40f0e0 0x140 0 0 0x3e1000 0x608 0x793000 0x108')

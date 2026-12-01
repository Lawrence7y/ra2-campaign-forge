import pefile,struct
from capstone import *
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
def off(v): return pe.get_offset_from_rva(v)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
def dis(rva,n,label,lim=40):
    print('--- %s RVA %#x ---'%(label,rva)); c=0
    for i in md.disasm(d[off(rva):off(rva)+n], ib+rva):
        print('   %#010x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=lim: break
dis(0x28c20,0x20,'crash-handler target of reason==0')
dis(0x28d60,0x60,'0x10028d60')
dis(0x2aca5,0x60,'EP')
dis(0x2a5e0,0x40,'CreateThread site ctx')
print()
print('=== fs:[0x30] / PEB refs (64 A1 30 00 00 00 / 64 8b) ===')
text=pe.sections[0]; tb=d[text.PointerToRawData:text.PointerToRawData+text.SizeOfRawData]; base=ib+text.VirtualAddress
for i in range(len(tb)-7):
    if tb[i]==0x64 and tb[i+1] in (0xa1,0x8b):
        seg=tb[i:i+8]
        print('  %#010x %s'%(base+i,seg.hex()))

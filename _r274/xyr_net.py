import pefile,struct
from capstone import *
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
def off(v): return pe.get_offset_from_rva(v)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def dis(rva,n,label,lim=200):
    print('=== %s RVA %#x ==='%(label,rva)); c=0
    for i in md.disasm(d[off(rva):off(rva)+n], ib+rva):
        print('  %#010x %-24s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=lim: break
# who references xwis.net 0x10046d20
text=pe.sections[0]; tb=d[text.PointerToRawData:text.PointerToRawData+text.SizeOfRawData]; base=ib+text.VirtualAddress
tgt=0x10046d20
hits=[base+i for i in range(len(tb)-4) if struct.unpack_from('<I',tb,i)[0]==tgt]
print('refs to 0x10046d20 (xwis.net):',[hex(x) for x in hits])
for h in hits:
    dis(h-0x50,0xb0,'site before %#x'%h)

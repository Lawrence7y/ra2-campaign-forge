import pefile,struct
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
def rd(va,n):
    o=pe.get_offset_from_rva(va-ib); return d[o:o+n]
print('[0x100415cc] =',hex(struct.unpack_from('<I',rd(0x100415cc,4))[0]))
print('.tls raw data:',rd(0x10052000,2).hex())
text=pe.sections[0]; tb=d[text.PointerToRawData:text.PointerToRawData+text.SizeOfRawData]; base=ib+text.VirtualAddress
# find _initterm-like: call sites referencing __xc_a/__xc_z pattern: look for push imm32 pairs (end,start) then call
print()
print('--- scan for push imm (in .rdata) pairs preceding a call: candidates for initterm ---')
tf=[s for s in pe.sections if s.Name.decode().rstrip('\0')=='.text'][0]
rdsec=[s for s in pe.sections if s.Name.decode().rstrip('\0')=='.rdata'][0]
rlo=ib+rdsec.VirtualAddress; rhi=rlo+rdsec.Misc_VirtualSize
txt_lo=ib+text.VirtualAddress; txt_hi=txt_lo+text.Misc_VirtualSize
from capstone import *
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
# locate function 0x1002acc8 (DllMain dispatcher) and disasm fully
def dis(va,n,lim=400):
    o=pe.get_offset_from_rva(va-ib); c=0
    for i in md.disasm(d[o:o+n],va):
        yield i; c+=1
        if c>=lim: return
print()
print('--- 0x1002acc8 DllMain dispatcher (first 90 insns) ---')
c=0
for i in dis(0x1002acc8,0x300,90):
    print('  %#010x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1

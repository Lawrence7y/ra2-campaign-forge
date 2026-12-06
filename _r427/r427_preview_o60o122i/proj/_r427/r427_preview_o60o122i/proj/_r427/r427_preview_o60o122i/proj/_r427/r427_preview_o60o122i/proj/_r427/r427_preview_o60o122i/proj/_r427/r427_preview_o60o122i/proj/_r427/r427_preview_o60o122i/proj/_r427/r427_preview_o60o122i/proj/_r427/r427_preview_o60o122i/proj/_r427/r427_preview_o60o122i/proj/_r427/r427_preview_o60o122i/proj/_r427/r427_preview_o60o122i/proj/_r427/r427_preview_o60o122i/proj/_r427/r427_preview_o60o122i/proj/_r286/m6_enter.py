import pefile, capstone, struct
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in pe.sections]
data=open(PE,'rb').read()
def sec_of(va):
    for n,vb,vs,pr in secs:
        if vb<=va<vb+vs: return (n,vb,vs,pr)
def va2off(va):
    n,vb,vs,pr=sec_of(va); return pr+(va-vb)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dis(a0,a1,label=''):
    print('--- %s ---'%label); a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(data[o:o+16],a):
            print('  %08x %-20s %-7s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: print('  %08x .byte %02x'%(a,data[o])); a+=1
dis(0x6d15c0,0x6d1660,'0x6d15c0..0x6d1660 (writes of 0x5544/0x5545)')
print('=== callers (E8/E9) of 0x6d1613-region function: find entry first ===')
# find function entry by backward scan for prologue

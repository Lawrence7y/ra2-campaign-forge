import pefile, capstone, struct
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=open(PE,'rb').read()
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return t[3]+(va-t[1])
def cstr(va):
    o=va2off(va); e=data.find(b'\0',o); return data[o:e].decode('latin1')
for va in (0x817f70,):
    print('  %08x "%s"'%(va,cstr(va)))
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dis(a0,a1,label=''):
    print('--- %s ---'%label); a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(data[o:o+16],a):
            print('  %08x %-20s %-7s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: print('  %08x .byte %02x'%(a,data[o])); a+=1
dis(0x7460ad0 if False else 0x730a90,0x730af0,'0x730a90 (called by 0x63a120 with edx=0x1e0)')

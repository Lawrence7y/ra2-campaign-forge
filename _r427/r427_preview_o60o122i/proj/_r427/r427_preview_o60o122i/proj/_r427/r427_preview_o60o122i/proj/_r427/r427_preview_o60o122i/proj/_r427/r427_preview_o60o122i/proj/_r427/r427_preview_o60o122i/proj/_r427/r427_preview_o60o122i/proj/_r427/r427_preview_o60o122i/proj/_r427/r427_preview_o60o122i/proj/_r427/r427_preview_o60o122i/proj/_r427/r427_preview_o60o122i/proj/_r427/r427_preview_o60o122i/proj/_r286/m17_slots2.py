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
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dis(a0,a1,label=''):
    print('--- %s ---'%label); a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(data[o:o+16],a):
            print('  %08x %-20s %-7s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: print('  %08x .byte %02x'%(a,data[o])); a+=1
dis(0x6cfba0,0x6cfbe0,'slot ctor loop 0x6cfba0')
dis(0x69dcf0,0x69fd60 if False else 0x69dd80,'slot ctor 0x69dcf0')
print('=== 0x750920 tail: identify semantics ===')
dis(0x7509ae,0x750a40,'0x750920 tail')
print('=== coverage numbers ===')
print('  0xb0cb78..0xb0cbdc = %d dwords'%((0xb0cbdc-0xb0cb78)//4))
print('  0xb0c1c0..0xb0cb20 = %d bytes = %d slots of 0x60'%(0xb0cb20-0xb0c1c0,(0xb0cb20-0xb0c1c0)//0x60))
print('  slot table byte span in 0x6d1660 loop: 0x%x'%(0xb0cbdc-0xb0cb78))

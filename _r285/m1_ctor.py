import pefile, capstone
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData) for s in pe.sections]
data=open(PE,'rb').read()
def va2off(va):
    for n,vb,rv,vs,pr in secs:
        if vb<=va<vb+vs: return pr+(va-vb)
def rd(va,n):
    o=va2off(va); return data[o:o+n]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def show(start,stop,label):
    print('=== %s %08x..%08x ==='%(label,start,stop))
    code=rd(start,stop-start)
    for i in md.disasm(code,start):
        b=' '.join('%02x'%x for x in i.bytes)
        print('%08x  %-22s %-7s %s'%(i.address,b,i.mnemonic,i.op_str))
show(0x4a2350,0x4a23c0,'sub ctor 0x4a2350')
show(0x6a4e60,0x6a4eb0,'base ctor 0x6a4e60')

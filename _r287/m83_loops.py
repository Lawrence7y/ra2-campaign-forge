import pefile, capstone, struct
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return None if t is None else t[3]+(va-t[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dec(a0,a1):
    out=[];a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str,ins.bytes.hex())); a=ins.address+ins.size; got=True; break
        if not got: break
    return out
for lo,hi,tag in ((0x6d0480,0x6d04a0,'loop1 head'),(0x6d05c0,0x6d05d4,'loop2 head')):
    print('==',tag)
    for a,s,m,o,b in dec(lo,hi): print('  ',hex(a),m,o,b)

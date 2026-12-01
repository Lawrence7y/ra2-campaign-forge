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
def dw(va): return struct.unpack('<I',rd(va,4))[0]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dec(a0,a1):
    out=[];a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: break
    return out
print('=== prologue 0x6d0680..0x6d06aa ===')
for a,s,m,o in dec(0x6d0680,0x6d06ac): print(hex(a),m,o)
print('=== tail 0x6d0980..0x6d09c0 ===')
for a,s,m,o in dec(0x6d0980,0x6d09c0): print(hex(a),m,o)
print('=== vtables around 0x7edfac / 0x7edfe0 ===')
for vt in (0x7edfac,0x7edfe0):
    print('VT',hex(vt))
    for i in range(24):
        v=dw(vt+4*i); print('   slot',i,'off',hex(4*i),hex(v))
print('=== 0x7ee000..0x7ee040 ===')
for a in range(0x7ee000,0x7ee040,4): print(hex(a),hex(dw(a)))

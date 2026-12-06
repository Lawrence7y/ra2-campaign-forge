import pefile, capstone, struct
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[]
for s in pe.sections:
    n=s.Name.rstrip(b'\0').decode(); vb=base+s.VirtualAddress
    vs=max(s.Misc_VirtualSize,s.SizeOfRawData); pr=s.PointerToRawData; rs=s.SizeOfRawData
    secs.append((n,vb,vs,pr,rs))
data=open(PE,'rb').read()
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def backed(va):
    t=sec_of(va)
    if not t: return None
    n,vb,vs,pr,rs=t
    off=va-vb
    return None if off>=rs else pr+off
def rd(va,n):
    o=backed(va)
    if o is None: return None
    return data[o:o+n]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def va2off(va):
    t=sec_of(va); return t[3]+(va-t[1])
def dis(a0,a1,label=''):
    print('--- %s ---'%label); a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(data[o:o+16],a):
            print('  %08x %-20s %-7s %s'%(ins.address,ins.bytes.hex(),ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: print('  %08x .byte %02x'%(a,data[o])); a+=1
print('=== section raw backing ===')
for n,vb,vs,pr,rs in secs: print('  %-8s va=%08x vsz=%06x raw=%06x rawsize=%06x backed_end=%08x'%(n,vb,vs,pr,rs,vb+rs))
print('=== 0xb0cb78 backed? ===', backed(0xb0cb78), backed(0xb0c1c0), backed(0xb0cc1c))
print('=== raw byte occurrences of dword 0xb0cb78 (file) ===')
tb=struct.pack('<I',0xb0cb78); print(' n=%d'%data.count(tb))
print('=== raw occurrences of 0xb0c1c0 / 0xb0cc1c / 0xb0cb3c ===')
for t in (0xb0c1c0,0xb0cc1c,0xb0cb3c,0xb0cb20,0xb0cb68,0xb0cb6c):
    print('  %08x n=%d'%(t,data.count(struct.pack('<I',t))))
dis(0x6d0600,0x6d0740,'0x6d0600..0x6d0740 dispatcher region')

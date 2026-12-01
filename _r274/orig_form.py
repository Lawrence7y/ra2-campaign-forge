import pefile,struct
d=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
for s in pe.sections:
    print('%-8s RVA %#010x..%#010x VA %#010x..%#010x'%('',s.VirtualAddress,s.VirtualAddress+s.Misc_VirtualSize,ib+s.VirtualAddress,ib+s.VirtualAddress+s.Misc_VirtualSize), s.Name)
print()
def sec(rva):
    for s in pe.sections:
        if s.VirtualAddress<=rva<s.VirtualAddress+s.Misc_VirtualSize: return s.Name.decode().rstrip('\0')
    return None
for v in (0x40f0e0,0x40f2f0,0x40ff8e,0x3e10d0,0x7955c0,0x793148,0x793150,0x793d68):
    print('  %#010x -> %s'%(v,sec(v)))
print()
print('=== read OFT at RVA 0x40f2f0 (original KERNEL32 name thunks) ===')
o=pe.get_offset_from_rva(0x40f2f0)
for k in range(6):
    t=struct.unpack_from('<I',d,o+4*k)[0]
    if t==0: break
    if t&0x80000000: print('   [%d] ord %d'%(k,t&0xffff)); continue
    oo=pe.get_offset_from_rva(t); hint=struct.unpack_from('<H',d,oo)[0]
    e=d.index(b'\0',oo+2); print('   [%d] %#x hint=%d name=%s'%(k,t,hint,d[oo+2:e].decode()))
print()
print('=== compare with .detour KERNEL32 OFT at RVA 0x793150 ===')
o2=pe.get_offset_from_rva(0x793150)
for k in range(6):
    t=struct.unpack_from('<I',d,o2+4*k)[0]
    if t==0: break
    if t&0x80000000: print('   [%d] ord %d'%(k,t&0xffff)); continue
    oo=pe.get_offset_from_rva(t); hint=struct.unpack_from('<H',d,oo)[0]
    e=d.index(b'\0',oo+2); print('   [%d] %#x hint=%d name=%s'%(k,t,hint,d[oo+2:e].decode()))
print()
print('=== name-thunk RVA sets equal? ===')
def names(base,rva):
    out=[]; oo=pe.get_offset_from_rva(rva)
    while True:
        t=struct.unpack_from('<I',d,oo)[0]
        if t==0: break
        if t&0x80000000: out.append(('ord',t&0xffff)); oo+=4; continue
        p=pe.get_offset_from_rva(t); e=d.index(b'\0',p+2); out.append(('name',struct.unpack_from('<H',d,p)[0],d[p+2:e].decode())); oo+=4
    return out
a=names('orig',0x40f2f0); b=names('inj',0x793150)
print('orig n=%d inj n=%d  identical list: %s'%(len(a),len(b),a==b))

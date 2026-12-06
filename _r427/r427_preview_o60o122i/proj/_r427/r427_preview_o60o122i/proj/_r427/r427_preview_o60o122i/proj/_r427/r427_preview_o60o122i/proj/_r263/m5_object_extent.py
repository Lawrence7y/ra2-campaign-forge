import struct,pefile,json
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True)
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
def rdva(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs):
            o=pr+(va-rva); return data[o:o+n]
def U(va): return struct.unpack('<I',rdva(va,4))[0]
print("=== vtable dumps")
for vt in (0x7edf38,0x7e1b04,0x7e1b0c,0x7edf50):
    vals=[U(vt+4*i) for i in range(8)]
    print('vt %08x ->'%vt, ['%08x'%v for v in vals])
print("=== byte identity 0x5b46e0 vs 0x40e3e0 (COMDAT folding)")
a=rdva(0x5b46e0,0x100); b=rdva(0x40e3e0,0x100)
n=0
while n<0x100 and a[n]==b[n]: n+=1
print('identical prefix bytes =',n, 'hex',hex(n))
print("=== GenericList object layout at 0xabefd8 (offsets from ctor writes)")
ctor_sites={0xabefd8:0x5b3af6,0xabefdc:0x5b3ad2,0xabeff0:0x5b3ae2,0xabefe0:0x5b3aec,
            0xabefe4:0x5b3acc,0xabefec:0x5b3adc,0xabefe8:0x5b3ad7}
for s in sorted(ctor_sites):
    print('  off +0x%02x  slot %08x  ctor write @%08x'%(s-0xabefd8,s,ctor_sites[s]))
print('  ctor write span = 0x%02x..0x%02x => object size at least 0x%02x'%(0,0x18,0x18+4))
print("=== zero-init groups (separate globals)")
for s in (0xabeff8,0xabeffc,0xabf000,0xabf004,0xabf018,0xabf01c,0xabf020,0xabf024):
    print('  %08x  (offset from 0xabefd8 = +0x%02x)'%(s,s-0xabefd8))
print("=== .data raw bytes at window (BSS -> all zero in file?)")
o=None
for nm,rva,vs,pr,rs in secs:
    if rva<=0xabefc0<rva+max(vs,rs): o=pr+(0xabefc0-rva)
print('  file bytes 0xabefc0..0xabf028: allzero=', all(x==0 for x in data[o:o+0x68]))

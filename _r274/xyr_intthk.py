import pefile,struct,hashlib
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
print('=== ILT (OriginalFirstThunk) vs IAT values ===')
for m in pe.DIRECTORY_ENTRY_IMPORT:
    print(' DLL',m.dll.decode())
    for t in m.imports[:3]:
        print('   name',t.name,'IAT RVA',hex(t.address),'IAT value(disk)',hex(struct.unpack_from('<I',e,pe.get_offset_from_rva(t.address))[0]))
    # ILT
    desc=m.struct
    if desc.OriginalFirstThunk:
        o=pe.get_offset_from_rva(desc.OriginalFirstThunk)
        vals=struct.unpack_from('<4I',e,o)
        print('   ILT RVA',hex(desc.OriginalFirstThunk),'first4',[hex(v) for v in vals])
        print('   FirstThunk',hex(desc.FirstThunk))
        print('   equal?', desc.OriginalFirstThunk==desc.FirstThunk)
print()
print('=== .tls dir + TLS raw ===')
t=pe.OPTIONAL_HEADER.DATA_DIRECTORY[9]
print(' TLS dir RVA',hex(t.VirtualAddress),'size',hex(t.Size))
o=pe.get_offset_from_rva(t.VirtualAddress)
print(' 6 dwords',[hex(x) for x in struct.unpack_from('<6I',e,o)])
print()
print('=== export dir raw ===')
x=pe.OPTIONAL_HEADER.DATA_DIRECTORY[0]
print(' RVA',hex(x.VirtualAddress),'size',hex(x.Size))
o=pe.get_offset_from_rva(x.VirtualAddress)
print(' 10 dwords',[hex(y) for y in struct.unpack_from('<10I',e,o)])
print()
print('=== import dir raw ===')
y=pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]
print(' RVA',hex(y.VirtualAddress),'size',hex(y.Size),' => descriptors',(y.Size)//20)
print()
print('=== section table raw bytes ===')
th=pe.OPTIONAL_HEADER.SizeOfOptionalHeader
ns=pe.FILE_HEADER.NumberOfSections
so=pe.DOS_HEADER.e_lfanew+4+20+th
print(' sec table offset',hex(so),'n',ns)
for k in range(ns):
    z=e[so+40*k:so+40*(k+1)]
    print('  ',z[:8].rstrip(b'\0').decode(), z.hex(' '))

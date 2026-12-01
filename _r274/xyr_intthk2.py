import pefile,struct
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
print('=== descriptors (from raw import dir) ===')
y=pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]
o=pe.get_offset_from_rva(y.VirtualAddress)
for i in range(4):
    d5=struct.unpack_from('<5I',e,o+20*i)
    if d5==(0,)*5: print('  term'); break
    print('  OFT(ILT)=%#x TS=%#x FC=%#x Name=%#x FT(IAT)=%#x  OFT==FT? %s'%(d5[0],d5[1],d5[2],d5[3],d5[4],d5[0]==d5[4]))
    oo=pe.get_offset_from_rva(d5[0]); fo=pe.get_offset_from_rva(d5[4])
    for k in range(3):
        a=struct.unpack_from('<I',e,oo+4*k)[0]; b=struct.unpack_from('<I',e,fo+4*k)[0]
        print('     [%d] ILT=%#x IAT(disk)=%#x  same=%s'%(k,a,b,a==b))
print()
print('=== .tls ===')
t=pe.OPTIONAL_HEADER.DATA_DIRECTORY[9]; o=pe.get_offset_from_rva(t.VirtualAddress)
print(' dir RVA',hex(t.VirtualAddress),'6dw',[hex(x) for x in struct.unpack_from('<6I',e,o)])
print('=== export ===')
x=pe.OPTIONAL_HEADER.DATA_DIRECTORY[0]; o=pe.get_offset_from_rva(x.VirtualAddress)
print(' 10dw',[hex(y2) for y2 in struct.unpack_from('<10I',e,o)])
print('=== import dir size/20 =',y.Size/20)
print()
print('=== section table ===')
so=pe.DOS_HEADER.e_lfanew+4+20+pe.OPTIONAL_HEADER.SizeOfOptionalHeader
for k in range(pe.FILE_HEADER.NumberOfSections):
    z=e[so+40*k:so+40*(k+1)]
    print('  %-8s %s'%(z[:8].rstrip(b'\0').decode(),z.hex(' ')))

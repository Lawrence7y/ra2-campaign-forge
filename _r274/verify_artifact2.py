import pefile,struct
d=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
rv=0x3e17db
o=pe.get_offset_from_rva(rv)
print('RVA %#x -> file offset %#x'%(rv,o))
print('context:',d[o-0x10:o+0x10].hex(' '))
for shift in (-2,-1,0,1,2):
    v=struct.unpack_from('<I',d,o+shift)[0]
    print('  shift %+d -> %#010x'%(shift,v))
print()
print('=== 4-aligned census of 0x40b93000 per section ===')
for s in pe.sections:
    seg=d[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
    hits=[hex(ib+s.VirtualAddress+i) for i in range(0,len(seg)-3,4) if struct.unpack_from('<I',seg,i)[0]==0x40b93000]
    hits8=[hex(ib+s.VirtualAddress+i) for i in range(0,len(seg)-3) if struct.unpack_from('<I',seg,i)[0]==0x40b93000]
    print('  %-8s aligned=%s byteexact=%s'%(s.Name.decode().rstrip('\0'),hits,hits8))
print()
e=open('ra2bench/XYR.dll','rb').read(); pe2=pefile.PE(data=e,fast_load=False); ib2=pe2.OPTIONAL_HEADER.ImageBase
txt=pe2.sections[0]; tva=ib2+txt.VirtualAddress; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]
ind=[tva+i for i in range(len(seg)-2) if seg[i]==0xff and seg[i+1] in (0xd0,0xd1,0xd2,0xd3,0xd6,0xd7,0x15,0x25)]
print('XYR .text indirect call/jmp site count:',len(ind))

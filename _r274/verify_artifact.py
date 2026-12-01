import pefile,struct
d=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
rd=[s for s in pe.sections if s.Name.decode().rstrip('\0')=='.rdata'][0]
raw=rd.PointerToRawData; va=ib+rd.VirtualAddress
for rva_off in (0x3e17db,):
    o=raw+rva_off
    print('=== RVA %#x (offset %#x) ==='%(va+rva_off,o))
    for shift in (-1,0,1):
        v=struct.unpack_from('<I',d,o+shift)[0]
        print('  shift %+d -> %#010x  in-image? %s'%(shift,v,0x400000<=v<0xb96000))
    # neighbourhood read as aligned-from-(o-1)
    print('  neighbourhood aligned at o-1:')
    for k in range(-3,4):
        v=struct.unpack_from('<I',d,o-1+4*k)[0]
        print('    [%+d] %#010x  mapped? %s'%(k,v,pe.get_offset_from_rva(v-ib) if 0x400000<=v<0xb96000 else 'n/a'))
print()
print('=== aligned census re-run: 0x40b93000 anywhere at 4-aligned offsets in each section ===')
for s in pe.sections:
    seg=d[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
    hits=[hex(ib+s.VirtualAddress+i) for i in range(0,len(seg)-3,4) if struct.unpack_from('<I',seg,i)[0]==0x40b93000]
    print('  %-8s aligned hits %s'%(s.Name.decode().rstrip('\0'),hits))
print()
print('=== indirect call census inside DllMain-reachable set (see callgraph2) ===')
e=open('ra2bench/XYR.dll','rb').read(); pe2=pefile.PE(data=e,fast_load=False); ib2=pe2.OPTIONAL_HEADER.ImageBase
txt=pe2.sections[0]; tva=ib2+txt.VirtualAddress; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]
ind=[tva+i for i in range(len(seg)-2) if seg[i]==0xff and seg[i+1] in (0xd0,0xd1,0xd2,0xd3,0xd6,0xd7,0x15,0x25)]
print('  total indirect call/jmp sites in .text:',len(ind))

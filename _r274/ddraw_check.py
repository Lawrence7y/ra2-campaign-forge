import pefile,struct
d=open('ra2bench/ddraw.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False)
print('ddraw.dll ImageBase',hex(pe.OPTIONAL_HEADER.ImageBase),'NSec',pe.FILE_HEADER.NumberOfSections,'EP',hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
for s in pe.sections:
    print('  %-10r VA %#010x vsz %#08x rsz %#08x ch %#010x'%(s.Name,s.VirtualAddress,s.Misc_VirtualSize,s.SizeOfRawData,s.Characteristics))
print()
print('=== ddraw .detour-like section content head ===')
for s in pe.sections:
    n=s.Name.rstrip(b'\0')
    if b'detour' in n:
        raw=s.PointerToRawData
        m=struct.unpack_from('<12I',d,raw)
        print('  section %r 12dw %s'%(n,[hex(x) for x in m]))
        print('   dword0>=0x40=%s dword1==0x727444=%s'%(m[0]>=0x40,m[1]==0x727444))
print()
print('=== is the 16-byte sig a PE-like key or an error-code table? neighbours in ddraw ===')
i=0x428a8
print('  sig at',hex(i))
print('  around:',d[i-0x18:i+0x18].hex(' '))
print()
print('=== in XYR: what points at 0x1003f3c8? (the sig) ===')
e=open('ra2bench/XYR.dll','rb').read(); p2=pefile.PE(data=e,fast_load=False)
seg=e[p2.sections[0].PointerToRawData:p2.sections[0].PointerToRawData+p2.sections[0].SizeOfRawData]
for k in range(len(seg)-3):
    if struct.unpack_from('<I',seg,k)[0]==0x1003f3c8:
        print('   push ref at VA %#x'%(0x10001000+k))

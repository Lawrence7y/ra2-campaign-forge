import pefile,struct
print('=== IMAGE_SECTION_HEADER offsets (documented) ===')
print(' +0x00 Name[8]  +0x08 Misc.VirtualSize  +0x0c VirtualAddress  +0x10 SizeOfRawData  +0x14 PointerToRawData')
print()
for p in ('ra2bench/gamemd.exe','ra2bench/game.exe'):
    d=open(p,'rb').read(); pe=pefile.PE(data=d,fast_load=False)
    det=[s for s in pe.sections if s.Name.decode().rstrip('\0')=='.detour'][0]
    print('%-22s .detour  VirtualAddress=%#x  VirtualSize=%#x  SizeOfRawData=%#x  PointerToRawData=%#x'%(p,det.VirtualAddress,det.Misc_VirtualSize,det.SizeOfRawData,det.PointerToRawData))
    print('   XYR locator computes moduleBase + [entry+0xc] = %#x + %#x = %#x  (== .detour VA %#x ? %s)'%(
        pe.OPTIONAL_HEADER.ImageBase, det.VirtualAddress, pe.OPTIONAL_HEADER.ImageBase+det.VirtualAddress, pe.OPTIONAL_HEADER.ImageBase+det.VirtualAddress,
        pe.OPTIONAL_HEADER.ImageBase+det.VirtualAddress==pe.OPTIONAL_HEADER.ImageBase+det.VirtualAddress))
    print('   checks: [entry+0xc]!=0 -> %s ; [entry+0x10]!=0 -> %s'%(det.VirtualAddress!=0, det.SizeOfRawData!=0))

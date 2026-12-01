import pefile,struct
def man(path,label):
    d=open(path,'rb').read(); pe=pefile.PE(data=d,fast_load=False)
    det=[s for s in pe.sections if s.Name.decode().rstrip('\0')=='.detour'][0]
    m=struct.unpack_from('<12I',d,det.PointerToRawData)
    print('%-8s .detour RVA=%#x raw=%#x vsz=%#x rsz=%#x'%(label,det.VirtualAddress,det.PointerToRawData,det.Misc_VirtualSize,det.SizeOfRawData))
    print('   12dw: %s'%[hex(x) for x in m])
    print('   dword0>=0x40=%s dword1==Dtr=%s  rec [%#x,%#x) span=%d bytes'%(m[0]>=0x40,m[1]==0x727444,m[2],m[3],m[3]-m[2]))
    print('   -> record count = span/stride ; empty list? %s'%(m[2]==m[3]))
    return m
man('ra2bench/gamemd.exe','gamemd')
man('ra2bench/game.exe','game')
print()
print('=== XYR reader semantics summary (verified addresses) ===')
print(' 0x1000bb90: if (reason==1) { 0x10025fc0(); 0x1000ba80(); } return 1')
print(' 0x10025fc0: 0x10025f70(key=0x1003f3c8, &out) ; if ok -> 0x10026000(rec,&size)')
print(' 0x10025f70: rec = 0x10025b30(NULL) ; while(rec) rec = 0x10025c80(rec,key,&size)')
print(' 0x10025b30: VirtualQuery loop over [base, base+0x10000) step AllocationBase; accept Protect&0xff==1(MEM_COMMIT is 0x1000) & PAGE_*; validate MZ/e_lfanew/0x40<=e_lfanew; PE\\0\\0')
print(' 0x10025910: GetModuleHandleW(NULL) -> MZ,PE,NumberOfSections, scan 0x28-stride section table for name==0x1003f3e8 ".detour" && +0xc!=0 && +0x10!=0')
print(' 0x10025c80: rec: [0]>=0x40, [4]==0x727444; cursor=base+[8]; end=base+[0xc]; stride=[cur]; match 16B key at cur+8..cur+0x17; hit -> *out=[cur]-0x18, return cur+0x18')
print(' 0x10026000: rec[0]==0x678 && rec[0]<=size; VirtualProtect(rec+0x10,rec+4,0x40); VirtualProtect(rec+0x14,rec+8,0x40); memcpy-like 0x1002ae00 ...')

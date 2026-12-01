import pefile,struct
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
ex=pe.DIRECTORY_ENTRY_EXPORT
print('export dir RVA',hex(pe.OPTIONAL_HEADER.DATA_DIRECTORY[0].VirtualAddress),'Base',ex.struct.Base,'NumFuncs',ex.struct.NumberOfFunctions,'NumNames',ex.struct.NumberOfNames)
for s in ex.symbols: print('  ord',s.ordinal,'name',s.name,'RVA',hex(s.address))
print()
# host-targeting string census: look for RA2/YR/gamemd/window markers
import re
pats=[b'gamemd',b'game.exe',b'GAME.EXE',b'Yuri',b'YURI',b'RA2',b'ra2',b'Red Alert',b'RedAlert',b'Westwood',b'WESTWOOD',b'XWIS',b'xwis',b'.pdb',b'Command',b'Conquer',b'MainLo',b'CommandClass',b'GetAsyncKeyState']
for p in pats:
    idx=[m.start() for m in re.finditer(re.escape(p),d)]
    if idx:
        print('%-16s %d hits: %s'%(p.decode('latin1'),len(idx),[hex(ib+pe.get_rva_from_offset(i)) for i in idx[:6]]))
print()
print('=== VirtualProtect / VirtualAlloc call-site function attribution ===')
# find function starts by simple prologue scan is unreliable; instead report 32 bytes before each site
sites={'VirtualProtect':0x1003f098,'VirtualAlloc':0x1003f0b4}
text=pe.sections[0]; tb=d[text.PointerToRawData:text.PointerToRawData+text.SizeOfRawData]; tbase=ib+text.VirtualAddress
for name,slot in sites.items():
    ls=[]
    for i in range(len(tb)-6):
        if tb[i]==0xff and tb[i+1]==0x15 and struct.unpack_from('<I',tb,i+2)[0]==slot: ls.append(tbase+i)
    print(name,len(ls),[hex(a) for a in ls])

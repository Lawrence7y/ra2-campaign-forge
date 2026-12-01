import pefile,struct,hashlib
d=open('ra2bench/XYR.dll','rb').read()
pe=pefile.PE(data=d,fast_load=False)
ib=pe.OPTIONAL_HEADER.ImageBase
# raw TLS dir
tlsdir=pe.OPTIONAL_HEADER.DATA_DIRECTORY[9]
off=pe.get_offset_from_rva(tlsdir.VirtualAddress)
vals=struct.unpack_from('<6I',d,off)
print('TLS dir RVA',hex(tlsdir.VirtualAddress),'rawvals',[hex(v) for v in vals])
cbva=vals[3]
print('cb array VA',hex(cbva),'-> rva',hex(cbva-ib))
cb_off=pe.get_offset_from_rva(cbva-ib)
for k in range(8):
    v=struct.unpack_from('<I',d,cb_off+4*k)[0]
    print(' cb[%d]'%k,hex(v))
    if v==0: break
print('--- all imports ---')
allimp=[]
for m in pe.DIRECTORY_ENTRY_IMPORT:
    print('DLL',m.dll.decode(),len(m.imports))
    for i in m.imports:
        allimp.append((m.dll.decode(),i.name.decode() if i.name else 'ord%d'%i.ordinal,hex(i.address)))
for x in allimp: print('  ',x[2],x[0],x[1])
print('total',len(allimp))
keys=['GetProcAddress','GetModuleHandleA','GetModuleHandleW','LoadLibraryA','LoadLibraryW','VirtualProtect','VirtualAlloc','WriteProcessMemory','CreateThread','CreateRemoteThread','SetWindowsHookExA','GetModuleFileNameA','Sleep','CreateFileA','RegOpenKeyA','WinExec','CreateProcessA','IsDebuggerPresent','GetTickCount','GetVersion','LoadLibraryExA']
print('--- notable present ---')
names={x[1] for x in allimp}
for k in keys: print('  ',k,'PRESENT' if k in names else '-')

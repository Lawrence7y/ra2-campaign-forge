import pefile,sys,hashlib,struct
p='ra2bench/XYR.dll'
d=open(p,'rb').read()
print('size',len(d),'sha256',hashlib.sha256(d).hexdigest())
pe=pefile.PE(data=d,fast_load=False)
ib=pe.OPTIONAL_HEADER.ImageBase
print('ImageBase',hex(ib),'EP',hex(ib+pe.OPTIONAL_HEADER.AddressOfEntryPoint),'NSec',pe.FILE_HEADER.NumberOfSections)
for s in pe.sections:
    print(' SEC',s.Name.decode().rstrip('\0'),'VA',hex(ib+s.VirtualAddress),'vsz',hex(s.Misc_VirtualSize),'rsz',hex(s.SizeOfRawData),'ch',hex(s.Characteristics))
print('EXPORTS:')
if hasattr(pe,'DIRECTORY_ENTRY_EXPORT'):
    for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        print('  ',e.ordinal,e.name,hex(ib+e.address))
print('IMPORTS:')
if hasattr(pe,'DIRECTORY_ENTRY_IMPORT'):
    tot=0
    for m in pe.DIRECTORY_ENTRY_IMPORT:
        print('  DLL',m.dll.decode(),'n',len(m.imports))
        tot+=len(m.imports)
        for i in m.imports[:6]:
            print('    ',i.name,hex(i.address))
    print(' total imports',tot)
print('TLS:')
if hasattr(pe,'DIRECTORY_ENTRY_TLS'):
    t=pe.DIRECTORY_ENTRY_TLS.struct
    print('  StartVA',hex(ib+t.StartAddressOfRawData),'EndVA',hex(ib+t.EndAddressOfRawData),'Idx',hex(ib+t.AddressOfIndex),'Cb',hex(ib+t.AddressOfCallBacks))
    base=t.AddressOfCallBacks
    off=base-ib
    for k in range(20):
        v=struct.unpack_from('<I',d,off+4*k)[0]
        if v==0: print('  cb[%d]=0 (term)'%k); break
        print('  cb[%d]='%k,hex(v))
print('DelayImports:',hasattr(pe,'DIRECTORY_ENTRY_DELAY_IMPORT'))
print('Rich/DBG dirs:',[(i,hex(pe.OPTIONAL_HEADER.DATA_DIRECTORY[i].VirtualAddress),hex(pe.OPTIONAL_HEADER.DATA_DIRECTORY[i].Size)) for i in range(16) if pe.OPTIONAL_HEADER.DATA_DIRECTORY[i].Size])

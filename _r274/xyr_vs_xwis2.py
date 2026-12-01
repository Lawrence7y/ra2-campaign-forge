import pefile,struct,re,hashlib,sys
def probe(path):
    d=open(path,'rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
    print('== %s size=%d sha=%s IB=%#x EP=%#x NSec=%d'%(path,len(d),hashlib.sha256(d).hexdigest()[:16],ib,ib+pe.OPTIONAL_HEADER.AddressOfEntryPoint,pe.FILE_HEADER.NumberOfSections))
    print('   secs:',[(s.Name.decode().rstrip('\0'),hex(ib+s.VirtualAddress),hex(s.Misc_VirtualSize)) for s in pe.sections])
    if hasattr(pe,'DIRECTORY_ENTRY_EXPORT'):
        print('   exports:',[(e.ordinal,e.name,hex(ib+e.address)) for e in pe.DIRECTORY_ENTRY_EXPORT.symbols][:6])
    print('   imports:',[(m.dll.decode(),len(m.imports)) for m in pe.DIRECTORY_ENTRY_IMPORT])
    for kw in (b'xwis.net',b'boost',b'asio',b'libjpeg',b'IJG',b'?X@@YAXXZ',b'XYR',b'xwis',b'.pdb'):
        print('   kw %-12s %d'%(kw.decode('latin1'),d.count(kw)))
    return d,pe,ib
for p in ('ra2bench/XYR.dll','ra2bench/xwis.dll','ra2bench/xwis0.dll','ra2bench/Wolapi.dll'):
    probe(p); print()

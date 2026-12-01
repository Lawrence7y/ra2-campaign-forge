import pefile,re
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
print('--- strings from 0x10044000 to end of .rdata ---')
rd=[s for s in pe.sections if s.Name.decode().rstrip('\0')=='.rdata'][0]
lo=pe.get_offset_from_rva(0x44000); hi=rd.PointerToRawData+rd.SizeOfRawData
for m in re.finditer(rb'[\x20-\x7e]{6,}',d[lo:hi]):
    rva=pe.get_rva_from_offset(lo+m.start())
    print('  %#010x %s'%(ib+rva,m.group().decode('latin1')))

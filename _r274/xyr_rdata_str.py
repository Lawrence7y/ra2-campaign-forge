import pefile,re
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
rd=[s for s in pe.sections if s.Name.decode().rstrip('\0')=='.rdata'][0]
lo=rd.PointerToRawData; hi=lo+rd.SizeOfRawData
print('rdata raw',hex(lo),hex(hi),'VA',hex(ib+rd.VirtualAddress))
print('--- strings len>=8 in .rdata ---')
n=0
for m in re.finditer(rb'[\x20-\x7e]{8,}',d[lo:hi]):
    rva=rd.VirtualAddress+m.start()
    print('  %#010x %s'%(ib+rva,m.group().decode('latin1'))); n+=1
    if n>160: break
print('total printed',n)

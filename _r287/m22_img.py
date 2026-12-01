import pefile, struct
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def off2va(off):
    for t in secs:
        if t[3]<=off<t[3]+t[4]: return t[1]+(off-t[3])
    return None
def sec_at(off):
    for t in secs:
        if t[3]<=off<t[3]+t[4]: return t[0]
    return 'NONE'
for v in (0x6d0680,0x6d1770,0x7edfb4,0x7edfac,0x7edfe0,0x7edfdc,0x7e8088):
    pat=struct.pack('<I',v); out=[]; i=raw.find(pat)
    while i!=-1:
        out.append((i,off2va(i),sec_at(i))); i=raw.find(pat,i+1)
    print('VAL',hex(v),'n=',len(out))
    for o in out: print('    fileoff',hex(o[0]),'va',hex(o[1]) if o[1] else '?','sec',o[2])

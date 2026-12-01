import pefile,struct,hashlib,re
def rich(d):
    # find Rich header
    i=d.find(b'Rich')
    if i<0: return None
    key=struct.unpack_from('<I',d,i+4)[0]
    j=d.rfind(b'DanS')
    if j<0: return None
    out=[]
    p=j+16
    while p<i:
        comp,=struct.unpack_from('<I',d,p); cnt,=struct.unpack_from('<I',d,p+4)
        out.append((comp^key, cnt^key)); p+=8
    return key,out
def pdb(d):
    r=[]
    for m in re.finditer(rb'[A-Za-z]:\\\\?[^\x00]{3,120}\.pdb',d):
        r.append(m.group().decode('latin1'))
    return r
for p in ('ra2bench/XYR.dll','ra2bench/xwis.dll','ra2bench/xwis0.dll'):
    d=open(p,'rb').read(); pe=pefile.PE(data=d,fast_load=False)
    print('==',p,len(d),hashlib.sha256(d).hexdigest())
    print('  TimeDateStamp',pe.FILE_HEADER.TimeDateStamp,'LinkerVer %d.%d'%(pe.OPTIONAL_HEADER.MajorLinkerVersion,pe.OPTIONAL_HEADER.MinorLinkerVersion),'SizeOfImage',hex(pe.OPTIONAL_HEADER.SizeOfImage),'EP',hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
    k=rich(d)
    if k: print('  RichKey',hex(k[0]),'entries',[(c,n) for c,n in k[1]])
    print('  PDB strings',pdb(d))
    if hasattr(pe,'DIRECTORY_ENTRY_DEBUG'):
        for e in pe.DIRECTORY_ENTRY_DEBUG:
            if e.struct.Type==2:
                sig=e.entry.PdbFileName
                import uuid
                print('  DEBUG cv: sig=%08X age=%d name=%s'%(e.entry.Signature_Data1 if hasattr(e.entry,'Signature_Data1') else -1, e.entry.Age if hasattr(e.entry,'Age') else -1, e.entry.PdbFileName))

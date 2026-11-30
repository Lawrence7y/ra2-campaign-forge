import struct,pefile,hashlib
def tls(p):
    d=open(p,'rb').read()
    pe=pefile.PE(p)
    oh=pe.OPTIONAL_HEADER; ib=oh.ImageBase
    print("\n=== %s  (size %d, sha256 %s)"%(p,len(d),hashlib.sha256(d).hexdigest()[:24]))
    print("  ImageBase %#x EP %#x Characteristics %#x DllChar %#x"%(ib,oh.AddressOfEntryPoint,pe.FILE_HEADER.Characteristics,oh.DllCharacteristics))
    def r2o(va):
        for s in pe.sections:
            v0=s.VirtualAddress+ib
            if v0<=va<v0+s.Misc_VirtualSize: return s.PointerToRawData+(va-v0)
        return None
    if not hasattr(pe,'DIRECTORY_ENTRY_TLS'):
        print("  no TLS directory"); return
    t=pe.DIRECTORY_ENTRY_TLS.struct
    print("  TLS: StartAddressOfRawData %#x EndAddressOfRawData %#x AddressOfIndex %#x AddressOfCallBacks %#x SizeOfZeroFill %#x Characteristics %#x"%(
        t.StartAddressOfRawData,t.EndAddressOfRawData,t.AddressOfIndex,t.AddressOfCallBacks,t.SizeOfZeroFill,t.Characteristics))
    cb=t.AddressOfCallBacks
    o=r2o(cb) if cb else None
    cbs=[]
    if o:
        k=0
        while True:
            v=struct.unpack_from('<I',d,o+4*k)[0]
            if v==0: break
            cbs.append(v); k+=1
            if k>32: break
    print("  TLS callbacks (%d):"%len(cbs),[hex(c) for c in cbs])
    for c in cbs: print("     callback VA %#x -> RVA %#x"%(c,c-ib))
    # entry point bytes
    if oh.AddressOfEntryPoint:
        eo=r2o(oh.AddressOfEntryPoint+ib)
        print("  DllMain(EP) RVA %#x first bytes: %s"%(oh.AddressOfEntryPoint,d[eo:eo+16].hex()))
    # exports by ordinal
    if hasattr(pe,'DIRECTORY_ENTRY_EXPORT'):
        for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            print("  export ord %d rva %#x name %s"%(e.ordinal,e.address,e.name))
for p in ('ra2bench/XYR.dll','ra2bench/xwis.dll'):
    tls(p)

import pefile,struct
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True)
IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode('latin1'),IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
d=open('ra2bench/gamemd.exe','rb').read()
def naive(va):  # WRONG method I used in m1/m2
    return d[va-0x812000+0x412000: va-0x812000+0x412000+8]
def correct(va):
    for n,sva,vs,rp,rs in secs:
        if sva<=va<sva+vs:
            off=va-sva
            if off<rs: return (n,d[rp+off:rp+off+8])
            return (n,None)
    return ('none',None)
print("== SELF-ERROR DEMO: naive vs correct reader at slots past .data RawSize ==")
print("  .data raw window covers VA %#x..%#x ; everything above is BSS"%(
    [s for s in secs if s[0]=='.data'][0][1],[s for s in secs if s[0]=='.data'][0][1]+[s for s in secs if s[0]=='.data'][0][4]))
for va in (0x87f538,0x87f548,0x87f550,0x87f558,0x87f5a8,0x87e8a8,0x87e8b0,0x87e8b8):
    n,v=correct(va); nv=naive(va)
    print("  %#010x sec=%-9s correct=%-18s naive=%s  %s"%(va,n,"BSS(no bytes)" if v is None else v.hex(),nv.hex(),"DIFFER" if (v is None or v!=nv) else "same"))
print("\n== which .rsrc bytes the naive reader was actually showing ==")
for va in (0x87f538,0x87f548):
    off=va-0x812000+0x412000
    print("  naive offset %#x -> real owning section:"%off)
    for n,sva,vs,rp,rs in secs:
        if rp<=off<rp+rs: print("     %s (raw %#x..%#x) => its VA %#x"%(n,rp,rp+rs,off-rp+sva))

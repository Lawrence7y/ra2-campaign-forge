import capstone, pefile
PE="ra2bench/gamemd.exe"
DATA=open(PE,"rb").read()
_pe=pefile.PE(PE,fast_load=True); IB=_pe.OPTIONAL_HEADER.ImageBase
SECS=[(s.Name.rstrip(b"\x00").decode(), s.VirtualAddress, max(s.Misc_VirtualSize,s.SizeOfRawData), s.PointerToRawData) for s in _pe.sections]
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); MD.detail=False
def r2o(va):
    rva=va-IB
    for n,v,sz,pr in SECS:
        if v<=rva<v+sz: return pr+(rva-v)
    return None
def rd(va,n):
    o=r2o(va); return DATA[o:o+n] if o is not None else b""
def dis(va,size):
    return list(MD.disasm_lite(rd(va,size),va))
def show(va,size,label=""):
    print("\n==== %s %08x ===="%(label,va))
    for a,sz,mn,op in dis(va,size):
        print("%08x: %-22s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
def sec_of(va):
    rva=va-IB
    for n,v,sz,pr in SECS:
        if v<=rva<v+sz: return n
    return None

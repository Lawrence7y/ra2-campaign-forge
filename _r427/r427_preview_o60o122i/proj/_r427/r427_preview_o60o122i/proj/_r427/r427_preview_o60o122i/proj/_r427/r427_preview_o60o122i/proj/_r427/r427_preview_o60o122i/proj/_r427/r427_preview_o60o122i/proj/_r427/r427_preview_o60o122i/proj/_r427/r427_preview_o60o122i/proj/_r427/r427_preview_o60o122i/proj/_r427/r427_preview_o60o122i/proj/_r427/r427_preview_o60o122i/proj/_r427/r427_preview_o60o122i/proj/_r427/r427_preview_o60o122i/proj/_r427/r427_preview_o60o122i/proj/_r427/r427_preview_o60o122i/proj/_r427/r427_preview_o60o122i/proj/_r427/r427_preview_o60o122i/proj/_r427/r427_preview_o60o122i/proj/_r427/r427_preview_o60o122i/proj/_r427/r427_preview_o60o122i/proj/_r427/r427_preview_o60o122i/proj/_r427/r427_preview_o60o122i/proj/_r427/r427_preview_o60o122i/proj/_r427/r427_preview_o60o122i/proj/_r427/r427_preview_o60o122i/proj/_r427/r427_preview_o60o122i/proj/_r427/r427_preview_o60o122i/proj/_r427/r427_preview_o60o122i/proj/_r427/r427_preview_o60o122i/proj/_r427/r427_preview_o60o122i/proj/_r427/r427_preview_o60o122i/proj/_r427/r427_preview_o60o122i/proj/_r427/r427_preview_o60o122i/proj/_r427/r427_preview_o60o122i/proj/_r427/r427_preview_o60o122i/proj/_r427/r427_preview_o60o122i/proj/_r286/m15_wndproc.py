import capstone, pefile
data=open("ra2bench/gamemd.exe","rb").read()
pe=pefile.PE("ra2bench/gamemd.exe",fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
def show(lo,hi,label=""):
    print("\n==== %s %08x..%08x ===="%(label,lo,hi))
    for a,sz,mn,op in md.disasm_lite(data[r2o(lo):r2o(lo)+(hi-lo)],lo):
        print("%08x: %-24s %s %s"%(a," ".join("%02x"%b for b in data[r2o(a):r2o(a)+sz]),mn,op))
show(0x648590,0x6485f0,"caller 0x6485c0")
show(0x649800,0x649860,"caller 0x649833")
show(0x55d880,0x55d8d0,"caller 0x55d8b4")
show(0x55e230,0x55e280,"caller 0x55e25c")

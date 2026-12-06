import capstone, pefile
data=open("ra2bench/gamemd.exe","rb").read()
pe=pefile.PE("ra2bench/gamemd.exe",fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def show(lo,hi,label=""):
    print("\n==== %s %08x ===="%(label,lo))
    for i in md.disasm(data[r2o(lo):r2o(lo)+(hi-lo)],lo):
        print("%08x: %-24s %s %s"%(i.address," ".join("%02x"%b for b in i.bytes),i.mnemonic,i.op_str))
show(0x4f4320,0x80,"0x4f4320")

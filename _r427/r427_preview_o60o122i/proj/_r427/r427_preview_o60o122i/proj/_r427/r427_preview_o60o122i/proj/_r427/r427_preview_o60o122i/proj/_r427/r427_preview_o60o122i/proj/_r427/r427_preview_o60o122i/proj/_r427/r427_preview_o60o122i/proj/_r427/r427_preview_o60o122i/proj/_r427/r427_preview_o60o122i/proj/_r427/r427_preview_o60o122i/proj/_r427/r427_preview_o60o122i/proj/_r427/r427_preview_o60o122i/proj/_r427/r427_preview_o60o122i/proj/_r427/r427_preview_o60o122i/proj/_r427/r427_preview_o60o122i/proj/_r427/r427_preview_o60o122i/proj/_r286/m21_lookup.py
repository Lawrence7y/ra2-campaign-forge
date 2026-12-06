import capstone, pefile, collections
data=open("ra2bench/gamemd.exe","rb").read()
pe=pefile.PE("ra2bench/gamemd.exe",fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
def show(lo,hi,label=""):
    print("\n==== %s %08x ===="%(label,lo))
    for a,sz,mn,op in md.disasm_lite(data[r2o(lo):r2o(lo)+(hi-lo)],lo):
        print("%08x: %-22s %s %s"%(a," ".join("%02x"%b for b in data[r2o(a):r2o(a)+sz]),mn,op))
show(0x55f6c0,0x80,"lookup 0x55f6c0")
show(0x55f6e0,0x90,"lookup 0x55f6e0")

import capstone, pefile, struct, collections
data=open("ra2bench/gamemd.exe","rb").read()
pe=pefile.PE("ra2bench/gamemd.exe",fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
_,TVA,TVS,TPR,TSR=[s for s in secs if s[0]=='.text'][0]
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
def show(lo,hi,label=""):
    print("\n==== %s %08x..%08x ===="%(label,lo,hi))
    for a,sz,mn,op in md.disasm_lite(data[r2o(lo):r2o(lo)+(hi-lo)],lo):
        print("%08x: %-28s %s %s"%(a," ".join("%02x"%b for b in data[r2o(a):r2o(a)+sz]),mn,op))
show(0x55e000,0x55e020,"around 0x55e015")
print("\n-- sample 0x533e5b insertion region (R285) --")
show(0x533d60,0x533da0,"0x533d20 insertion")
# vtable for 0x87f680 class: find CTOR 0x40bd70
show(0x40bd70,0x50,"ctor 0x40bd70")

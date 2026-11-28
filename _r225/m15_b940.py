import capstone
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=False
for lo,tag in ((0x7be940,'0x7be940'),):
    print("=== %s ==="%tag)
    end=lo
    for i in md.disasm(data[f2o(lo):f2o(lo)+0x400],lo):
        print("  %08x %-14s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); end=i.address+i.size
    print("scan end 0x%x"%end)

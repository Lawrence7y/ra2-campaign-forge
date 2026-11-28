import capstone
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
for lo,hi,tag in ((0x7be6a0,0x7be720,'prologue of registrant'),
                  (0x7be720,0x7be850,'switch body')):
    print("=== %s [0x%x,0x%x) ==="%(tag,lo,hi))
    for i in md.disasm(data[f2o(lo):f2o(hi)],lo):
        print("  %08x  %-20s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    print()

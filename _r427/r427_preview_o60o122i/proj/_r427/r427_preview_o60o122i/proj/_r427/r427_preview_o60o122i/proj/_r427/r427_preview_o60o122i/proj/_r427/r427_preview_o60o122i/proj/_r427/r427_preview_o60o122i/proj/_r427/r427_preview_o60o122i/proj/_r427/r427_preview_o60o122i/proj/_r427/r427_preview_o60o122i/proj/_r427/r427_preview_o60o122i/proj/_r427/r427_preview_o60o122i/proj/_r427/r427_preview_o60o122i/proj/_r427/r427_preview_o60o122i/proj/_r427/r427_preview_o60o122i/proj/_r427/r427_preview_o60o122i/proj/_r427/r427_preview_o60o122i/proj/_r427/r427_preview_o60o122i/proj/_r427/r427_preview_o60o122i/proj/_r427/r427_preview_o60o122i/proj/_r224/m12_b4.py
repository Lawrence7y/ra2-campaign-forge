import capstone,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; md.skipdata=True
for a,ln,lab in ((0x7c7b04,0xc0,'0x7c7b04 tail of 0x7c7b1c path -> 0x7c7bc0'),
                 (0x7c7bc0,0x60,'B2c entry 0x7c7bc0'),
                 (0x7c7d40,0x30,'B2c tail 0x7c7d40')):
    print("===== %s ====="%lab)
    for i in md.disasm(data[f2o(a):f2o(a)+ln],a):
        print("  %08x  %-20s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    print()

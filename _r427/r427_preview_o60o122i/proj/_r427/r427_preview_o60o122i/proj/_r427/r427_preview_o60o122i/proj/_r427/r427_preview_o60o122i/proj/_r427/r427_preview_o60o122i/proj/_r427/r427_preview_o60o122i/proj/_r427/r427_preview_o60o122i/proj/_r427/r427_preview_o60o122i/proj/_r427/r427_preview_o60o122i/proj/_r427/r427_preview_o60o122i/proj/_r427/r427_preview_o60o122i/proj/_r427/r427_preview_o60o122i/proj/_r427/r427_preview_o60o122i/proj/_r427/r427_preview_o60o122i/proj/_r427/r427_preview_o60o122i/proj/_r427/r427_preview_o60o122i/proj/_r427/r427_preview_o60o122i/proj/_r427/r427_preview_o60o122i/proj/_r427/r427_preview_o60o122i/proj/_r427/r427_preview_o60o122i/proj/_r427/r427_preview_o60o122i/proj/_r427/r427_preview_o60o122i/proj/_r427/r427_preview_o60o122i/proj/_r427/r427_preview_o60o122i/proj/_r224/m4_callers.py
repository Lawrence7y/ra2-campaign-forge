import capstone
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
for name,a,back in (('0x7c24a2',0x7c24a2,0x60),('0x7c2557',0x7c2557,0x60),('0x7c2a74',0x7c2a74,0x50)):
    print("===== context around %s ====="%name)
    for i in md.disasm(data[f2o(a-back):f2o(a)+0x30],a-back):
        mark='>>' if i.address==a else '  '
        print("%s %08x  %-22s %s %s"%(mark,i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    print()

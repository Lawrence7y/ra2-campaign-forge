import capstone
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def dump(a,ln,limit=40):
    print("----- 0x%x -----"%a)
    c=0
    for i in md.disasm(data[f2o(a):f2o(a)+ln],a):
        print("%08x  %-22s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=limit: break
dump(0x7c75b2,0x60,26)
dump(0x7c75cc,0x60,26)
dump(0x7c7788,0x60,26)

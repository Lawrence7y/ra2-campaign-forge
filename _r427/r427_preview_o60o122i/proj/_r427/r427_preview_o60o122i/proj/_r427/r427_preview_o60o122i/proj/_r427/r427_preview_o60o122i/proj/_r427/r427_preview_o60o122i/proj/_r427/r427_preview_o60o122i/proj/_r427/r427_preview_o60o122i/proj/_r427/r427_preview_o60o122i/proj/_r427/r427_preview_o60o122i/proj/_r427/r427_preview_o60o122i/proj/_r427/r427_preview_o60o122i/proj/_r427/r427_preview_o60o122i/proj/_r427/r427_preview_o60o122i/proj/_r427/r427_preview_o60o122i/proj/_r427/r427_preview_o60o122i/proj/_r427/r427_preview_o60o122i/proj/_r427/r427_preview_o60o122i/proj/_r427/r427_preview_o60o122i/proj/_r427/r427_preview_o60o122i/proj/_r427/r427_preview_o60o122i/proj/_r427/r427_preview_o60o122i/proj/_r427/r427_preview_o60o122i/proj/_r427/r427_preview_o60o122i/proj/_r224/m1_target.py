import capstone,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; md.skipdata=True
print("===== 0x7c7371 full =====")
for i in md.disasm(data[f2o(0x7c7371):f2o(0x7c7371)+0x400],0x7c7371):
    print("%08x  %-24s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    if i.mnemonic=='ret' or i.mnemonic=='retn': break

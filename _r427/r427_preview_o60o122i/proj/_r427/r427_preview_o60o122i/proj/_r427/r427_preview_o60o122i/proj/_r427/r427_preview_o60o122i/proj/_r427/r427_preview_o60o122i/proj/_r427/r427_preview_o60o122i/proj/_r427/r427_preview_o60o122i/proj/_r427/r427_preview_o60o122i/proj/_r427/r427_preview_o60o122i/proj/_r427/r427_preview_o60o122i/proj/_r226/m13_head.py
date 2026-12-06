import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
for i in md.disasm(data[f2o(0x7c2590):f2o(0x7c2640)],0x7c2590):
    print("  %08x %-18s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))

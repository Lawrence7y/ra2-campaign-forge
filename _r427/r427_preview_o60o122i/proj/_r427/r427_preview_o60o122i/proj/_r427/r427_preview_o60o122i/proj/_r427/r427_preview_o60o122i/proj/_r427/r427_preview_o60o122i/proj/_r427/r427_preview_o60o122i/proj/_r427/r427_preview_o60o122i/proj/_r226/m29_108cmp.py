import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
for a in (0x7bd6da,0x7be512,0x7be72a,0x7be7d0,0x7c2969,0x7c312a,0x7c33c6,0x7c372e):
    print("=== site %08x ==="%a)
    for i in md.disasm(data[f2o(a):f2o(a)+24],a):
        print("   %08x %-16s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))

import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def dump(lo,hi,tag):
    print("=== %s ==="%tag)
    for i in md.disasm(data[f2o(lo):f2o(hi)],lo):
        print("  %08x %-18s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
dump(0x6f07c0,0x6f07f0,'writers of f2/f3 at 0x6f07d9/df')
dump(0x7bd6b0,0x7bd6e8,'reader 0x7bd6bb (f2/f3 key) + 0x108 use')

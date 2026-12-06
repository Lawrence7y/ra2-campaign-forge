import capstone,hashlib,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def dump(lo,hi,tag):
    print("=== %s ==="%tag)
    for i in md.disasm(data[f2o(lo):f2o(hi)],lo):
        print("  %08x  %-20s %-8s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
dump(0x7c37a0,0x7c3800,'B tail')
print()
print("=== entry of 0x7c2d00 and its callers 0x759xxx context ===")
for a in (0x759ac8,0x759b47,0x759d2a,0x759dde,0x759e34):
    print("--- caller site %08x prev 20 B: %s"%(a,data[f2o(a)-20:f2o(a)].hex()))
    for i in md.disasm(data[f2o(a)-20:f2o(a)],a-20):
        print("    %08x %-14s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))

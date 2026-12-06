import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def dump(lo,hi,tag):
    print("=== %s ==="%tag)
    for i in md.disasm(data[f2o(lo):f2o(hi)],lo):
        print("  %08x  %-20s %-8s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
dump(0x7c2ee0,0x7c2f60,'A: first slot call 0x7c2f17')
dump(0x7c2ff0,0x7c3070,'A: second slot call 0x7c301c')
dump(0x7c3750,0x7c3800,'B: full body')

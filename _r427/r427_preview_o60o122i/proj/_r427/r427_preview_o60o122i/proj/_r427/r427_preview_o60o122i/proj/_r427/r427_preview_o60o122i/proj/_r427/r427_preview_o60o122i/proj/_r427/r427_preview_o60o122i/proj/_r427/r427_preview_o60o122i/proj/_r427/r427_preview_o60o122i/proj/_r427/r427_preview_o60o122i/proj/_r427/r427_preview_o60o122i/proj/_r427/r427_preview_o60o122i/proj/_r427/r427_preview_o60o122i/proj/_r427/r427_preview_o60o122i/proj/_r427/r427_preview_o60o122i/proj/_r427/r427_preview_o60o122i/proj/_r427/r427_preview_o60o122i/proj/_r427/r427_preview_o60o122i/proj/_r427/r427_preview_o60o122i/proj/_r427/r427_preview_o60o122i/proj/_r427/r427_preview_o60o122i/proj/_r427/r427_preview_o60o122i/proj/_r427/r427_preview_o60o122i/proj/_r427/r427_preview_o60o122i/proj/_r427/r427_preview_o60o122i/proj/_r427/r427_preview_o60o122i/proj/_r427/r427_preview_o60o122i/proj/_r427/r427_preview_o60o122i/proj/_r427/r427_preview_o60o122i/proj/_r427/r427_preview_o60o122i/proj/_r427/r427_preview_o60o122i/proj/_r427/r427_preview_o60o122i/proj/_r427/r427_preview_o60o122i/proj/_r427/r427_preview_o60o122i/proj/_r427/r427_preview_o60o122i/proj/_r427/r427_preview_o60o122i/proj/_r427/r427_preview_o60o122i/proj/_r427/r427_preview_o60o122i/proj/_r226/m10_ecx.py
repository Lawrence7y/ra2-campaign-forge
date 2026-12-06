import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def dump(lo,hi,tag):
    print("=== %s ==="%tag)
    for i in md.disasm(data[f2o(lo):f2o(hi)],lo):
        print("  %08x  %-16s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
dump(0x759aa8,0x759ad8,'c1 full')
dump(0x759b28,0x759b58,'c2 full')
dump(0x759d08,0x759d38,'c3 full')
dump(0x759dc0,0x759de8,'c4 full')
dump(0x759e10,0x759e44,'c5 + entry')

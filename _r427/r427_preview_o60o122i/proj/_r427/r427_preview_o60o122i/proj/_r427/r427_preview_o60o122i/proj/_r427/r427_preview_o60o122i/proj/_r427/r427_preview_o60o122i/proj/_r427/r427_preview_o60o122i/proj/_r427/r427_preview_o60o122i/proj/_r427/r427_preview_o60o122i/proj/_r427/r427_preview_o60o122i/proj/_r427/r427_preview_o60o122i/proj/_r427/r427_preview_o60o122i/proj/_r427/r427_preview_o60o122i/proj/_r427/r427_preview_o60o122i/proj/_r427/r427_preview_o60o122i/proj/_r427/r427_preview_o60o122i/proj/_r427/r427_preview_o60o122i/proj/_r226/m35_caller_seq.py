import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def dump(lo,hi,tag):
    print("=== %s ==="%tag)
    for i in md.disasm(data[f2o(lo):f2o(hi)],lo):
        print("  %08x %-18s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
dump(0x759955,0x7599b0,'fn 0x759940: 0x7c3690/0x7c3710 callers')
dump(0x759c40,0x759c90,'fn 0x759c30: 0x7c3690/0x7c3710 callers')
dump(0x759e70,0x759ead,'fn 0x759e10/next: 0x7c35c0 caller')

import capstone,hashlib,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def dump(lo,hi,tag):
    print("=== %s ==="%tag)
    for i in md.disasm(data[f2o(lo):f2o(hi)],lo):
        print("  %08x  %-18s %-8s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
# 1) full caller call instruction context (forward)
for a,tag in ((0x759ac8,'c1'),(0x759b47,'c2'),(0x759d2a,'c3'),(0x759dde,'c4'),(0x759e34,'c5')):
    print("--- caller %s %08x"%(tag,a))
    for i in md.disasm(data[f2o(a):f2o(a)+12],a):
        print("    %08x %-14s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
# 2) function containing 0x7c2bff (registrar call). walk back to boundary
print("=== walk back from 0x7c2bff to boundary ===")
dump(0x7c2bd0,0x7c2c70,'0x7c2bd0..0x7c2c70')

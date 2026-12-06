import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
print("=== 0x759d70..0x759df0 (decide boundary between 0x759c30 and 0x759dde) ===")
for i in md.disasm(data[f2o(0x759d70):f2o(0x759df0)],0x759d70):
    print("  %08x %-18s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== candidate entry pre-bytes ===")
for a in (0x759d87,0x759da5,0x759db4,0x759dde):
    print("  0x%08x prev16 %s"%(a,data[f2o(a)-16:f2o(a)].hex()))

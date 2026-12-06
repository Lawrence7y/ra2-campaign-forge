import capstone,hashlib,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
# 0x7c25fd..0x7c25ff: ebx = alloc'd 0x7dc object
# check what object the caller 0x7597b4 constructs: esi in 0x759790
print("=== 0x759790 (factory caller) head 40 ===")
for i in list(md.disasm(data[f2o(0x759790):f2o(0x759790)+200],0x759790))[:40]:
    print("  %08x %-18s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))

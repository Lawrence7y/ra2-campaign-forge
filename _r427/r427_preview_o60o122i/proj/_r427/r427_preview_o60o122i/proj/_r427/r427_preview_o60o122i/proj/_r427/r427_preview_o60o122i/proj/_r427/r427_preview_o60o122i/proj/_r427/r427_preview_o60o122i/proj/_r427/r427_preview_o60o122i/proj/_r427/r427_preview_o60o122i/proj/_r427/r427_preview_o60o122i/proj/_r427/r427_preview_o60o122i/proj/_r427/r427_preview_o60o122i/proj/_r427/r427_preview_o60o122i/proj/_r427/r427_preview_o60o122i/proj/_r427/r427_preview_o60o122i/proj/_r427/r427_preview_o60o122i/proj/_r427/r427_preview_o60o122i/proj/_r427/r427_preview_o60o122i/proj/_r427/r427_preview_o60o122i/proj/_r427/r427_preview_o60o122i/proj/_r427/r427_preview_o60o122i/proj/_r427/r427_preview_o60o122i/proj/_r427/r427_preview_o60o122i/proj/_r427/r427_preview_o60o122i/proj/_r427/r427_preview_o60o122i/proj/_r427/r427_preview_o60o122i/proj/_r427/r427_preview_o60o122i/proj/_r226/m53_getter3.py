import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
print("=== 0x7c3710 full body + boundary check ===")
for i in md.disasm(data[f2o(0x7c3708):f2o(0x7c3740)],0x7c3708):
    print("  %08x %-18s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== caller 0x759996 uses: comparing which output to 1/4 ===")
for i in md.disasm(data[f2o(0x759980):f2o(0x7599d0)],0x759980):
    print("  %08x %-18s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== caller 0x759c78 uses ===")
for i in md.disasm(data[f2o(0x759c60):f2o(0x759cb0)],0x759c60):
    print("  %08x %-18s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))

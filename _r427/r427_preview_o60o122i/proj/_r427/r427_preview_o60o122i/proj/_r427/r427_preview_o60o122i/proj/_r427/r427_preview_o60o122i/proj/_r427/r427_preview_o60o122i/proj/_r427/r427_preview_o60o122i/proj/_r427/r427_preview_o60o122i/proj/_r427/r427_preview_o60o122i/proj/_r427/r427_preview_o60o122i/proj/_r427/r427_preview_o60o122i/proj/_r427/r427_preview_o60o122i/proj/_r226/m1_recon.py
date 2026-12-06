import pefile, struct, capstone, hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256", hashlib.sha256(data).hexdigest(), "size", len(data))
pe=pefile.PE(P, fast_load=True)
for s in pe.sections:
    print("%-8s VA=%08x vsize=%08x raw=%08x rawsize=%08x" % (s.Name.rstrip(b'\0').decode(), s.VirtualAddress+0x400000, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
for t in (0x7c2cfa,0x7c3746,0x7c3750):
    print("--- %08x" % t)
    for i in list(md.disasm(data[f2o(t)-8:f2o(t)+56], t-8))[:10]:
        print("   %08x  %-16s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print("--- preceding bytes context 0x7c2ce0..0x7c2cfa:", data[f2o(0x7c2ce0):f2o(0x7c2cfa)].hex())
print("--- preceding bytes context 0x7c3720..0x7c3746:", data[f2o(0x7c3720):f2o(0x7c3746)].hex())

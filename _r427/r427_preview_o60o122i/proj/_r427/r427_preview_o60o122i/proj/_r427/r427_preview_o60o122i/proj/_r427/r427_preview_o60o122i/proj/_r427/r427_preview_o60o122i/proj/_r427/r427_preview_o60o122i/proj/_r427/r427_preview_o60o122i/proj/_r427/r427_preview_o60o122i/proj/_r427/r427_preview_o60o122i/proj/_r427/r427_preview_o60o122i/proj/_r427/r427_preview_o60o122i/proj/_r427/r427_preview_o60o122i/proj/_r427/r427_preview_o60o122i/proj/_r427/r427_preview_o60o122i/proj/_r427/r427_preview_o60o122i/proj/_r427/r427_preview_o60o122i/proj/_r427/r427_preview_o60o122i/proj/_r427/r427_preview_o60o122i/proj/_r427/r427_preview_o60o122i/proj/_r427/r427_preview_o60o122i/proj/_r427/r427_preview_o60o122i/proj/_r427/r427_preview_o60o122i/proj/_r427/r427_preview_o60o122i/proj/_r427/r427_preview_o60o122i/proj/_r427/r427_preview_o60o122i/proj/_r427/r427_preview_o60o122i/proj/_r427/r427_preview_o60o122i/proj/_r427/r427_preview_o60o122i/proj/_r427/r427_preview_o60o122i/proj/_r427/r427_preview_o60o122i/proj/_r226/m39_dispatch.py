import struct,hashlib,capstone
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
print("=== 0x7bf240 dword run (obj+0x40 default dispatch table) ===")
for k in range(0,40,4):
    a=0x7bf240+k
    v=struct.unpack('<I',data[f2o(a):f2o(a)+4])[0]
    tag=''
    if 0x401000<=v<0x7e1000: tag='  -> .text 0x%x'%v
    print("   +0x%02x %08x  %08x %10d%s"%(k,a,v,v,tag))
print()
print("=== 0x7bf240 region code before it (0x7bf20a..0x7bf240) ===")
for i in md.disasm(data[f2o(0x7bf20a):f2o(0x7bf240)],0x7bf20a):
    print("   %08x %-16s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))

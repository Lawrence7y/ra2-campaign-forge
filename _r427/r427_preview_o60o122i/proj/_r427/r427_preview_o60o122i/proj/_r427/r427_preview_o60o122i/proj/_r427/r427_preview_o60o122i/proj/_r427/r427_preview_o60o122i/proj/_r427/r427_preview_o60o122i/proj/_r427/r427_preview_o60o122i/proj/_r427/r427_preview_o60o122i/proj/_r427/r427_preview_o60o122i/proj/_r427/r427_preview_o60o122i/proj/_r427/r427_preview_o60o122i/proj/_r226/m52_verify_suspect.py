import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
print("=== is 0x6f07d9 a real instruction start? walk from a known boundary ===")
# find nearest preceding ret+nop boundary before 0x6f07d9
x=None
for a in range(0x6f0700,0x6f0800):
    i=list(md.disasm(data[f2o(a):f2o(a)+8],a))[:1]
    if i and i[0].mnemonic.startswith('ret') and i[0].address+i[0].size<len(data)-f2o(a):
        nxt=i[0].address+i[0].size
        if data[f2o(nxt)]==0x90: x=nxt
print("  nearest ret+padding boundary before 0x6f07d9:", '%08x'%x if x else 'NONE')
if x:
    print("  linear decode from that boundary covering 0x6f07d9:")
    for i in md.disasm(data[f2o(x):f2o(x)+0x60],x):
        mark=' <== 0x6f07d9' if i.address<=0x6f07d9<i.address+i.size else ''
        print("    %08x..%08x %-16s %-7s %s%s"%(i.address,i.address+i.size,i.bytes.hex(),i.mnemonic,i.op_str,mark))
print()
print("=== 0x408095 context: f3 write ===")
for i in md.disasm(data[f2o(0x408080):f2o(0x4080a5)],0x408080):
    print("   %08x %-16s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))

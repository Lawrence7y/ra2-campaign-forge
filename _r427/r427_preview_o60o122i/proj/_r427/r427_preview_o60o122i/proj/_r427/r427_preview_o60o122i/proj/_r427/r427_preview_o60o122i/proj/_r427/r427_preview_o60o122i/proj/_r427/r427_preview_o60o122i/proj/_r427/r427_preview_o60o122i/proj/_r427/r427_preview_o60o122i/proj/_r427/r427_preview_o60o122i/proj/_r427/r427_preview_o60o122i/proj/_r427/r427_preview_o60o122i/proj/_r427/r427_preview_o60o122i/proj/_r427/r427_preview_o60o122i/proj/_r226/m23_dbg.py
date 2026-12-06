import capstone,hashlib,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
print("== D1: actual op_str of mov ecx,0x1f7 and window before rep stosd ==")
for i in md.disasm(data[f2o(0x7c2632):f2o(0x7c2648)],0x7c2632):
    print("   %08x %-14s %-8s %r"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print("\n== D2: pre-12B windows of the 5 caller sites ==")
for a in (0x759ac8,0x759b47,0x759d2a,0x759dde,0x759e34):
    seg=data[f2o(a)-14:f2o(a)]
    print("   %08x  %s"%(a,seg.hex()))
print("\n== D3: rel8 arrivals to 0x7c3eb0 (eb/7x/e0..e3) ==")
tg=0x7c3eb0; hits=[]
for off in range(f2o(0x401000),f2o(0x7e1000)-2):
    b=data[off]
    if b in (0xeb,) or 0x70<=b<=0x7f or 0xe0<=b<=0xe3:
        rel=struct.unpack('<b',data[off+1:off+2])[0]
        src=0x401000+(off-0x1000)
        dst=src+2+rel
        if dst==tg: hits.append((src,b))
print("   rel8 hits:",len(hits),['%08x'%s for s,b in hits])
print("\n== D4: what byte pattern at 0x7c3e80..0x7c3e9c ==")
for i in md.disasm(data[f2o(0x7c3e80):f2o(0x7c3e9c)],0x7c3e80):
    print("   %08x..%08x %-14s %s %s"%(i.address,i.address+i.size,i.bytes.hex(),i.mnemonic,i.op_str))

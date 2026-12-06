import capstone,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=False
print("=== 0x7be700 .. 0x7be850 (the imm32 stores) ===")
for i in md.disasm(data[f2o(0x7be700):f2o(0x7be850)],0x7be700):
    print("  %08x  %-22s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== 0x759980 .. 0x7599e0 ===")
for i in md.disasm(data[f2o(0x759980):f2o(0x7599e0)],0x759980):
    print("  %08x  %-22s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== byte check at the 17 imm32 targets: first 8 bytes + decode ===")
T=[0x7c6c79,0x7c6b70,0x7c3d60,0x7c3eb0,0x7c6fc8,0x7c39c0,0x7c6dd6,0x7c4b80,
   0x7c4f90,0x7c4730,0x7c6e94,0x7c4260,0x7c43a0,0x7c6d40,0x7c57d0,0x7c53a0]
for t in T:
    b=data[f2o(t):f2o(t)+10]
    ins=next(md.disasm(b,t),None)
    print("  %08x  %-22s  %-14s %s"%(t,b.hex(),(ins.mnemonic+' '+ins.op_str) if ins else '?', 'ALL-CC-PAD' if b[:1]==b'\xcc' else ''))

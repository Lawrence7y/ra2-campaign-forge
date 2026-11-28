import capstone,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=False
print("=== 0x666030..0x666110 (the double/int initializer) ===")
for i in md.disasm(data[f2o(0x666030):f2o(0x666110)],0x666030):
    print("   %08x %-16s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== assemble the object image written ===")
vals={0x730:'ebp',0x744:'ebx',0x748:'edi',0x750:'ebp',0x758:'ebx',0x75c:'0x3fe00000',
      0x760:'ebx',0x764:'0x40080000',0x768:'ebx',0x76c:'eax=0x3ff00000',0x770:'ebx',
      0x774:'eax',0x778:'ebx',0x77c:'eax',0x780:'ebx',0x784:'eax',0x788:'0x7d0',0x78c:'0x3e8'}
for k in sorted(vals): print("   [+0x%03x] = %s"%(k,vals[k]))
print("   => pairs (0x75c,0x760)=(0x3fe00000,ebx) (0x764,0x768)=(0x40080000,ebx) (0x76c,0x770)=(0x3ff00000,ebx)")
print("      (0x774,0x778)=(0x3ff00000,ebx) (0x77c,0x780)=(0x3ff00000,ebx) (0x784,0x788)=(0x3ff00000,0x7d0?)")
print("      NOTE 0x784 gets eax and 0x788 gets 0x7d0 -> not aligned as a double there")
print()
b=data[f2o(0x6660b4):f2o(0x6660c4)]
print("   bytes 0x6660b4..0x6660c4:",b.hex())
print("   decode from 0x6660b4:",[(hex(i.address),i.bytes.hex(),i.mnemonic+' '+i.op_str) for i in md.disasm(b,0x6660b4)])

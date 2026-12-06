import capstone
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
lite=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); lite.detail=False; lite.skipdata=False
print("=== 0x7599f5..0x759a30 (jmp target of the 0x7c6c79/0x7c6b70 registration) ===")
for (a,s,m,o) in lite.disasm_lite(data[f2o(0x7599f5):f2o(0x759a30)],0x7599f5):
    print("   %08x  %-22s %s %s"%(a,data[f2o(a):f2o(a)+s].hex(),m,o))
print()
print("=== 0x759960..0x7599b5 (the containing function head) ===")
for (a,s,m,o) in lite.disasm_lite(data[f2o(0x759960):f2o(0x7599b5)],0x759960):
    print("   %08x  %-22s %s %s"%(a,data[f2o(a):f2o(a)+s].hex(),m,o))

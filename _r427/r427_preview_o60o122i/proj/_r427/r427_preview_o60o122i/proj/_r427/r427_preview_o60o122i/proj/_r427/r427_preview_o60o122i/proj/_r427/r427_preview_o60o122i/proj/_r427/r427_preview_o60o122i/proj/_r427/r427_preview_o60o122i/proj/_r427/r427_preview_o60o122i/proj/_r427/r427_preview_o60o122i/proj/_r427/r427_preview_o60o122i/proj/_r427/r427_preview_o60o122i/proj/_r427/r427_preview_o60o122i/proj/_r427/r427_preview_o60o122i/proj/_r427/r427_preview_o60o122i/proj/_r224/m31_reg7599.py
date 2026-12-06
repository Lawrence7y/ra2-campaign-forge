import capstone,struct,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
lite=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); lite.detail=False; lite.skipdata=True
print("=== 0x7599b0..0x7599f0 ===")
for (a,s,m,o) in lite.disasm_lite(data[f2o(0x7599b0):f2o(0x7599f0)],0x7599b0):
    print("   %08x  %-20s %s %s"%(a,data[f2o(a):f2o(a)+s].hex(),m,o))
print()
# 谁把 0x7c6c79/0x7c6b70 当值存储？全 .text 的 imm32 站点已在 m21 找到（0x7599c2/0x7599ce/0x759ca8）
print("=== 三个 imm32 站点上下文 ===")
for c in (0x7599c2,0x7599ce,0x759ca8):
    print("  -- site 0x%x --"%c)
    for (a,s,m,o) in lite.disasm_lite(data[f2o(c-0x18):f2o(c)+0x18],c-0x18):
        mk='>>' if a==c else '  '
        print("   %s %08x %-18s %s %s"%(mk,a,data[f2o(a):f2o(a)+s].hex(),m,o))
    print()

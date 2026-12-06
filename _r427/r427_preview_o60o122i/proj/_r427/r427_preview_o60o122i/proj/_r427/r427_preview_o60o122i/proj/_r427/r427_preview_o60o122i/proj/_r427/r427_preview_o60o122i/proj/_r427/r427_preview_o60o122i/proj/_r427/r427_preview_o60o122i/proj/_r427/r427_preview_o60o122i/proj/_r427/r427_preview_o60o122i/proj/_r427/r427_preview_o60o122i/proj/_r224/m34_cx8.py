import capstone
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=False
print("=== cx==8 两条分支的落点 0x7c75cc 与返回值来源 ===")
for a in (0x7c7384,0x7c738a,0x7c7390,0x7c7395,0x7c739f,0x7c75c3,0x7c75c9,0x7c75cc,0x7c75d1,0x7c75d2):
    i=next(md.disasm(data[f2o(a):f2o(a)+10],a),None)
    print("   %08x  %-18s %s %s"%(a,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== 谁把 byte[obj+0x3e]/byte[obj+0x3f] 写进去（0x7c29f8 附近）===")
for (a,s,m,o) in capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32).disasm_lite(data[f2o(0x7c2a00):f2o(0x7c2a40)],0x7c2a00):
    print("   %08x  %s %s"%(a,m,o))

import capstone
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def dis(lo,hi,tag):
    print("=== %s [0x%x,0x%x) ==="%(tag,lo,hi))
    for i in md.disasm(data[f2o(lo):f2o(hi)],lo):
        print("  %08x  %-20s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    print()
dis(0x7bf0b0,0x7bf134,'0x780 default A full')
dis(0x7be640,0x7be6a5,'registrant entries 0x7be640/0x7be660/0x7be670')
dis(0x6660c0,0x666110,'other-class 0x6660c0 writes')
dis(0x7be820,0x7be832,'shared fail tail 0x7be82a')

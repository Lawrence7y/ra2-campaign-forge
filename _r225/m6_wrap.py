import capstone,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def body(lo,tag,maxto=None):
    print("=== %s 0x%x ==="%(tag,lo))
    end=lo
    for i in md.disasm(data[f2o(lo):f2o(lo)+0x400],lo):
        print("  %08x  %-20s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
        end=i.address+i.size
        if i.mnemonic in ('ret','retf') and end>lo: break
    print("   [end 0x%x, len %d]"%(end,end-lo)); print()
body(0x7bea40,'slot 0x77c default A')
body(0x7bf140,'slot 0x77c alt B')

import pefile, struct
from capstone import *
pe = pefile.PE('ra2bench/gamemd.exe', fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Name.decode().rstrip('\x00')) for s in pe.sections]
def r2o(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+rs: return pr+(va-v)
    return None
md=Cs(CS_ARCH_X86, CS_MODE_32); md.detail=True
def dis(va,n):
    o=r2o(va); out=[]
    for i in md.disasm(data[o:o+n], va):
        out.append((i.address, i.mnemonic+' '+i.op_str))
    return out
targets=[0x40b3e0,0x40b400,0x40b460,0x40b490,0x40b4c0,0x40b4f0,0x40b500,0x40b520]
for t in targets:
    print("### 0x%08x"%t)
    for a,s in dis(t,0x60):
        print("  0x%08x  %s"%(a,s))

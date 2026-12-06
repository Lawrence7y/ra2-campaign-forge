# i_xwis2.py -- R277 I: xwis reader bodies + its .detour entry point chain + host-XOR control
import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def load(p):
    pe=pefile.PE(p,fast_load=True); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
    secs=[(s.Name.rstrip(b'\0').decode('latin1'), ib+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
    return pe,d,ib,secs
p="ra2bench/xwis.dll"; pe,d,ib,secs=load(p)
def vao(va):
    for nm,b,vsz,raw,rsz in secs:
        if b<=va<b+min(vsz,rsz): return raw+(va-b)
def code(a,b,tag=''):
    print("\n--- %08x..%08x %s ---"%(a,b,tag))
    for i in md.disasm(d[vao(a):vao(a)+(b-a)],a): print("   %08x: %-7s %s"%(i.address,i.mnemonic,i.op_str))
# driver around 0x10033bd7
code(0x10033b30,0x10033c30,"xwis driver before push .detour")
code(0x10033c30,0x10033d40,"xwis reader A + tag check")
# also the xyr sibling: what calls 0x1000bb99's function? (find fn start)
peY,dY,ibY,secsY=load("ra2bench/XYR.dll")
def vaoY(va):
    for nm,b,vsz,raw,rsz in secsY:
        if b<=va<b+min(vsz,rsz): return raw+(va-b)
i=0x1000bb99
while dY[vaoY(i)-1]==0xCC: i-=1
i-=0
print("\n=== XYR caller fn start %08x ==="%i)
for ins in md.disasm(dY[vaoY(i-40):vaoY(i)+8],i-40): print("   %08x: %-7s %s"%(ins.address,ins.mnemonic,ins.op_str))

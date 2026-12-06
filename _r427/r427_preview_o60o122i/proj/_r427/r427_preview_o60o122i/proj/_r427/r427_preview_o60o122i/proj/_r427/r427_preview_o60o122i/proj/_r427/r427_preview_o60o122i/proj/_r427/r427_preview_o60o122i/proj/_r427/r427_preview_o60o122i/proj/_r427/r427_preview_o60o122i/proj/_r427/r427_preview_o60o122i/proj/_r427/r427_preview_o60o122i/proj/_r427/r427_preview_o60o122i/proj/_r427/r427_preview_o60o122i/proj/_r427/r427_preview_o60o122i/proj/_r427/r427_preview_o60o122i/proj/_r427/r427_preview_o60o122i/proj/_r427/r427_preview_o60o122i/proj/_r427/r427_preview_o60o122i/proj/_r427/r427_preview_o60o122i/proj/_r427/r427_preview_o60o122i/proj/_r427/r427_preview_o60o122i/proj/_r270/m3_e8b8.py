import pefile, struct
from capstone import *
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Name.decode().rstrip('\0')) for s in pe.sections]
def r2o(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+rs: return pr+(va-v)
def rd(va,n):
    o=r2o(va); return data[o:o+n] if o is not None else b''
TEXT=rd(0x401000,0x3df38d)
# 1. dword literal census for 0x87e8b8 in .text
lit=struct.pack('<I',0x87e8b8)
hits=[]; i=TEXT.find(lit)
while i>=0:
    hits.append(0x401000+i); i=TEXT.find(lit,i+1)
print("dword 0x87e8b8 literal in .text:",len(hits),[hex(x) for x in hits])
md=Cs(CS_ARCH_X86,CS_MODE_32)
def ctx(va,back=12):
    o=r2o(va-back); out=[]
    for ins in md.disasm(data[o:o+back+8], va-back):
        out.append("%08x  %s %s"%(ins.address,ins.mnemonic,ins.op_str))
    return out
for h in hits:
    print("--- @%08x"%h)
    for l in ctx(h-6 if h-6>=0x401000 else h): print("   ",l)
# 2. disassemble ctor 0x42a6d0 region
print("=== 0x42a6d0..0x42a780 ===")
o=r2o(0x42a6d0)
for ins in md.disasm(data[o:o+0xb0],0x42a6d0): print("  %08x  %s %s"%(ins.address,ins.mnemonic,ins.op_str))

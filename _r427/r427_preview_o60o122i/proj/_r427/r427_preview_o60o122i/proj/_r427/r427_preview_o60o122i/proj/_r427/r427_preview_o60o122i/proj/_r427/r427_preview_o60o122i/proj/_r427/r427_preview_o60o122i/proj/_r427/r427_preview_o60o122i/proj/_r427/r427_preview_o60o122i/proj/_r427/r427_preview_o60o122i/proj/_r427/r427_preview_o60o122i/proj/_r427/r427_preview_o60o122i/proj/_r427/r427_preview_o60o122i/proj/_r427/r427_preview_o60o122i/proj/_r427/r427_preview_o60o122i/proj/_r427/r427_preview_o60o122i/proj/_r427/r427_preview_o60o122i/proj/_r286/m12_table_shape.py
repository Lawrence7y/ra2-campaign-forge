import capstone, pefile, struct, collections, re
data=open("ra2bench/gamemd.exe","rb").read()
pe=pefile.PE("ra2bench/gamemd.exe",fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
_,TVA,TVS,TPR,TSR=[s for s in secs if s[0]=='.text'][0]
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
def show(lo,hi,label=""):
    print("\n==== %s %08x..%08x ===="%(label,lo,hi))
    for a,sz,mn,op in md.disasm_lite(data[r2o(lo):r2o(lo)+(hi-lo)],lo):
        print("%08x: %-28s %s %s"%(a," ".join("%02x"%b for b in data[r2o(a):r2o(a)+sz]),mn,op))
show(0x55e420,0x55e4c0,"0x55e420 called at entry of 0x55dee0")
show(0x55df60,0x55dfb0,"branch 0x55df78 region")
# who builds 0xb7883c (default record ptr) and vtable presence
p=struct.pack("<I",0xb7883c); idx=0; hits=[]
while True:
    i=data.find(p,idx)
    if i<0: break
    hits.append(i); idx=i+1
print("\n0xb7883c dword-imm total=%d"%len(hits))
for h in hits:
    for n,va0,vs,pr,sr in secs:
        if pr<=h<pr+sr: print("  VA %08x (sec %s)"%(va0+(h-pr),n))

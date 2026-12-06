import capstone, pefile, collections
data=open("ra2bench/gamemd.exe","rb").read()
pe=pefile.PE("ra2bench/gamemd.exe",fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
_,TVA,TVS,TPR,TSR=[s for s in secs if s[0]=='.text'][0]
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
def show(va,size,label=""):
    print("\n==== %s %08x ===="%(label,va))
    for a,sz,mn,op in md.disasm_lite(data[r2o(va):r2o(va)+size],va):
        print("%08x: %-28s %s %s"%(a," ".join("%02x"%b for b in data[r2o(a):r2o(a)+sz]),mn,op))
show(0x55e0e0,0xd0,"continuation of 0x55dee0")
# callers
calls=collections.defaultdict(list)
for off in range(0,TVS,0x10000):
    blob=data[TPR+off:TPR+min(off+0x10000,TVS)]; base=TVA+off
    for a,sz,mn,op in md.disasm_lite(blob,base):
        if mn=="call" and op.startswith("0x"):
            calls[int(op,16)].append(a)
for t in (0x55dee0,0x55e000,0x55e420,0x55f6e0):
    print("callers %08x: %d %s"%(t,len(calls.get(t,[])),["%08x"%x for x in calls.get(t,[])][:12]))

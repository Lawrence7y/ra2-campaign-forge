import capstone, pefile, collections
data=open("ra2bench/gamemd.exe","rb").read()
pe=pefile.PE("ra2bench/gamemd.exe",fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
_,TVA,TVS,TPR,TSR=[s for s in secs if s[0]=='.text'][0]
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
calls=collections.defaultdict(list)
for off in range(0,TVS,0x10000):
    blob=data[TPR+off:TPR+min(off+0x10000,TVS)]; base=TVA+off
    for a,sz,mn,op in md.disasm_lite(blob,base):
        if mn=="call" and op.startswith("0x"):
            calls[int(op,16)].append(a)
for t in (0x55dee0,0x55e420,0x55f6e0,0x55f6c0,0x55f6a0):
    print("%08x callers=%d %s"%(t,len(calls.get(t,[])),["%08x"%x for x in calls.get(t,[])][:15]))
print("\n== aligned dump 0x55dfa0..0x55e020 ==")
for a,sz,mn,op in md.disasm_lite(data[r2o(0x55dfa0):r2o(0x55dfa0)+0x90],0x55dfa0):
    print("%08x: %-24s %s %s"%(a," ".join("%02x"%b for b in data[r2o(a):r2o(a)+sz]),mn,op))

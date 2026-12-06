import capstone, pefile, struct, re, collections
data=open("ra2bench/gamemd.exe","rb").read()
pe=pefile.PE("ra2bench/gamemd.exe",fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
_,TVA,TVS,TPR,TSR=[s for s in secs if s[0]=='.text'][0]
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
# Build addr->insn map lazily per 64K for text, but only store disasm once in dict (size ~1M insns -> memory heavy). Instead do two targeted passes.
def scan_pat(targets):
    res=collections.defaultdict(list)
    for off in range(0,TVS,0x10000):
        blob=data[TPR+off:TPR+min(off+0x10000,TVS)]
        base=TVA+off
        for a,sz,mn,op in md.disasm_lite(blob,base):
            if mn=="call" and op.startswith("0x"):
                res[int(op,16)].append(a)
    return res
calls=scan_pat(None)
for t in (0x533f50,0x533d20,0x5fb320):
    print("callers of %08x: %d -> %s"%(t,len(calls.get(t,[])),", ".join("%08x"%x for x in calls.get(t,[]))))
# dword immediates of 0x533f50 in whole image (vtable slot)
for t in (0x533f50,0x87f668,0x87f65c,0x87f680):
    p=struct.pack("<I",t); idx=0; hits=[]
    while True:
        i=data.find(p,idx)
        if i<0: break
        hits.append(i); idx=i+1
    vas=[]
    for h in hits:
        for n,va0,vs,pr,sr in secs:
            if pr<=h<pr+sr: vas.append(va0+(h-pr))
    print("\n%08x dword-imm total=%d vas=%s"%(t,len(hits),", ".join("%08x"%v for v in vas)))

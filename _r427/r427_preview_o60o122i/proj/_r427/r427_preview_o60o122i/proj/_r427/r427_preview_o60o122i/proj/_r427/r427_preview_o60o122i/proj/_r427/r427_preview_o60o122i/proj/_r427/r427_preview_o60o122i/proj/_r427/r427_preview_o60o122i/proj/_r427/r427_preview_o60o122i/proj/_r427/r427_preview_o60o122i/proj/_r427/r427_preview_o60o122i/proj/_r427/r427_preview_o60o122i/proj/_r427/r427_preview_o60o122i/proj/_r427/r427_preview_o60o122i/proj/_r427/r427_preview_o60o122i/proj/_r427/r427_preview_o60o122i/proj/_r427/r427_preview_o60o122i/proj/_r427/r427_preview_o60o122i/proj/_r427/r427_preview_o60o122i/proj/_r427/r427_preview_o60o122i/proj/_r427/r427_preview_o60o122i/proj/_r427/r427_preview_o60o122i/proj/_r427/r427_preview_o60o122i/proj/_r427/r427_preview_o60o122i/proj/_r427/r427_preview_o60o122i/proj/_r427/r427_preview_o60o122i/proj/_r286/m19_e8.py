import capstone, pefile, struct
data=open("ra2bench/gamemd.exe","rb").read()
pe=pefile.PE("ra2bench/gamemd.exe",fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
_,TVA,TVS,TPR,TSR=[s for s in secs if s[0]=='.text'][0]
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
sites=[]; total_e8=0
for off in range(0,TVS,0x10000):
    blob=data[TPR+off:TPR+min(off+0x10000,TVS)]; base=TVA+off
    for a,sz,mn,op in md.disasm_lite(blob,base):
        if mn=="call":
            total_e8+=1
            if op.startswith("0x"): sites.append((a,int(op,16)))
print("total call insns=%d direct=%d"%(total_e8,len(sites)))
tt=set(t for a,t in sites)
print("distinct targets=%d"%len(tt))
# byte-level ground truth: count E8 occurrences whose target == 0x55dee0
tgt=0x55dee0; pat=struct.pack("<i",tgt)
gt=[]
for i in range(len(data)-5):
    if data[i]==0xE8:
        rel=struct.unpack("<i",data[i+1:i+5])[0]
        if (IB+i-  (TPR-TVA) if False else 0): pass
# simplified: va = i - TPR + TVA for text only
gt=[]
for i in range(TPR,TPR+TSR-5):
    if data[i]==0xE8:
        rel=struct.unpack("<i",data[i+1:i+5])[0]
        va=TVA+(i-TPR)
        if va+5+rel==tgt: gt.append(va)
print("byte-level E8->0x55dee0 taps:",["%08x"%x for x in gt])
print("disasm-level finds:",["%08x"%a for a,t in sites if t==tgt])
for t in (0x55e420,0x533f50,0x55dee0):
    bl=["%08x"%a for a,tt_ in sites if tt_==t]
    print("\ntarget %08x: %d sites %s"%(t,len(bl),bl[:10]))

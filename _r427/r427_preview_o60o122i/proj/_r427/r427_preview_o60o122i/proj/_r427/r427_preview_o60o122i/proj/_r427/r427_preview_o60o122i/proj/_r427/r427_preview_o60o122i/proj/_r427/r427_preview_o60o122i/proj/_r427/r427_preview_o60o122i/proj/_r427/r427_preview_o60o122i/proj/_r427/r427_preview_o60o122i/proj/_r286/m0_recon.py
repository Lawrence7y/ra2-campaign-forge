import capstone, pefile, sys, struct
PE="/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
pe=pefile.PE(PE, fast_load=True)
IMAGE_BASE=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
data=open(PE,"rb").read()
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
    return None
def rd(va,n):
    o=r2o(va)
    return data[o:o+n] if o is not None else b""
md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail=False
def dis(va,n,limit=400):
    out=[]
    o=r2o(va); blob=data[o:o+n]
    for i in md.disasm_lite(blob,va):
        out.append(i)
        if len(out)>=limit: break
    return out
print("IMAGE_BASE=%08x"%IMAGE_BASE)
print("sections:", [(n,hex(v),hex(vs)) for n,v,vs,pr,sr in secs])
for fn in (0x731060,0x7311c0):
    print("\n=== %08x first 200 insns ==="%fn)
    for a,sz,mn,op in dis(fn,700,200):
        print("%08x: %-24s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))

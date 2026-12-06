import capstone, pefile, re, collections
data=open("ra2bench/gamemd.exe","rb").read()
pe=pefile.PE("ra2bench/gamemd.exe",fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
_,TVA,TVS,TPR,TSR=[s for s in secs if s[0]=='.text'][0]
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
def cstr(va,ma=64):
    o=r2o(va); e=data.index(b"\x00",o)
    return data[o:min(e,o+ma)]
for t in (0x82767c,0x82764c,0x827048,0xa8f5b4):
    o=r2o(t)
    print("%08x: raw=%s  ascii=%r"%(t," ".join("%02x"%b for b in data[o:o+24]),data[o:o+24]))
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def sites_in(lo,hi):
    out=[]
    for a,sz,mn,op in md.disasm_lite(data[r2o(lo):r2o(lo)+(hi-lo)],lo):
        if mn in("call","jmp") and op.startswith("dword ptr ["):
            m=re.match(r"dword ptr \[(\w+) \+ (0x[0-9a-f]+)\]$",op)
            if m: out.append((a,mn,m.group(1),int(m.group(2),16),op))
    return out
regions={"5fb320 dispatch":(0x5fb320,0x5fc120),"48bb60":(0x48bb00,0x48bd00),"55dee0":(0x55dee0,0x55e160),"533d20":(0x533d20,0x533f20),"533f50":(0x533f50,0x533fd0),"4741f0":(0x4741f0,0x474330)}
for n,(lo,hi) in regions.items():
    s=sites_in(lo,hi)
    print("\n[%s] indirect call/jmp sites=%d"%(n,len(s)))
    for a,mn,r,disp,op in s:
        if disp==0x20: mark=" <<SLOT8"
        else: mark=""
        print("  %08x %s [%s+0x%x]%s"%(a,mn,r,disp,mark))

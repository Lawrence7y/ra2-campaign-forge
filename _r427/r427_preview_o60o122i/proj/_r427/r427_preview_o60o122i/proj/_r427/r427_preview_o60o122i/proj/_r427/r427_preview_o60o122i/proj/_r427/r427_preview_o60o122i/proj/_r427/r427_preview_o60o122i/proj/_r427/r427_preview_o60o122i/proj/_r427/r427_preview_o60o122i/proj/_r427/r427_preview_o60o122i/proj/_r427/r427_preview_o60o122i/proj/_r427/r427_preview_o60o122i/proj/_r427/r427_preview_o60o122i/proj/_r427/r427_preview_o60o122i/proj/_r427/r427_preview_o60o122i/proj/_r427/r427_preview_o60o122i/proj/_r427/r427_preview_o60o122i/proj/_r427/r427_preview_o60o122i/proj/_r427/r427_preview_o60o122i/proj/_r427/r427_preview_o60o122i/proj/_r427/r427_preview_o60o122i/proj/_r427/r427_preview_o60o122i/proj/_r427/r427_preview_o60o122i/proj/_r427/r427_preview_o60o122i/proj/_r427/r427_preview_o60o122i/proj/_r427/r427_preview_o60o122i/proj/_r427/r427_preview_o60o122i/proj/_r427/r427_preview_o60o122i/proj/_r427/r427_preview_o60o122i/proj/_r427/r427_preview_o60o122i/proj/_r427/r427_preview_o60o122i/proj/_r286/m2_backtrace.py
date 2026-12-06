import capstone, pefile, re, struct, collections
PE="ra2bench/gamemd.exe"
pe=pefile.PE(PE, fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
data=open(PE,"rb").read()
_,TVA,TVS,TPR,TSR=[s for s in secs if s[0]=='.text'][0]
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
# gather all text insns once into dict addr->(mn,op,size) incrementally per 64KB, only for needed windows later
def dis_range(va,size):
    o=r2o(va); return list(md.disasm_lite(data[o:o+size],va))
sites=[l.split()[0] for l in open("_r286/slot8_sites.txt")]
HOT={0x87f65c:"cmdobj_array",0x87f680:"tbl_base",0x87f684:"tbl_count",0x87f688:"tbl_cap",0x87f68c:"tbl_sorted",0x87f690:"tbl_step",0x7eb84c:"vt_cmd_A",0x7eb874:"vt_cmd_B"}
import sys
def near_globals(site, back=0x300):
    try: a=int(site,16)
    except: return []
    start=max(TVA,a-back)
    # align: step back until a plausible instruction stream starts; use 16-byte granularity tries
    found=[]
    for delta in range(0,16):
        s=start+delta
        ins=dis_range(s,a-s+16)
        # find target index
        idx=None
        for k,(ia,sz,mn,op) in enumerate(ins):
            if ia==a: idx=k; break
        if idx is None: continue
        # check that disassembly covered contiguously from s to a
        contig=all(ins[k][0]+ins[k][1]==ins[k+1][0] for k in range(len(ins)-1))
        if not contig: continue
        win=ins[max(0,idx-120):idx+1]
        for ia,sz,mn,op in win:
            for t,name in HOT.items():
                if ("0x%x"%t) in op or ("0x%08x"%t) in op:
                    found.append((ia,name,op,mn))
        if found: break
    return found
print("=== sites with hotkey/cmd-vtable refs in preceding window ===")
hits=0
for s in sorted(sites):
    f=near_globals(s)
    if f:
        hits+=1
        print("%s: %s"%(s,", ".join("%s@%x(%s)"%(n,ia,op) for ia,n,op,mn in f[:6])))
print("total candidate sites=%d"%hits)

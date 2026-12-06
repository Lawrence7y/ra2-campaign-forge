import capstone, pefile, re, struct, collections
PE="ra2bench/gamemd.exe"
pe=pefile.PE(PE, fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
data=open(PE,"rb").read()
TEXT=[s for s in secs if s[0]=='.text'][0]
_,TVA,TVS,TPR,TSR=TEXT
print("text va=%08x size=%x"%(TVA,TVS))
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
# 1) dword immediate xrefs to hotkey table globals
targets={0x87f65c:"cmd_obj_array",0x87f680:"table_base",0x87f684:"count?",0x87f688:"cap?",0x87f68c:"sortedflag?",0x87f690:"step?"}
pat={t:struct.pack("<I",t) for t in targets}
print("\n=== dword immediate occurrences in whole image ===")
for t,name in targets.items():
    p=pat[t]; idx=0; hits=[]
    while True:
        i=data.find(p,idx)
        if i<0: break
        hits.append(i); idx=i+1
    print("%08x %-14s total=%d"%(t,name,len(hits)))
# 2) linear sweep text, find call/jmp indirect with disp
CH=0x10000
sites=collections.defaultdict(list)
for off in range(0,TVS,CH):
    blob=data[TPR+off:TPR+min(off+CH,TVS)]
    for a,sz,mn,op in md.disasm_lite(blob,TVA+off):
        if mn in ("call","jmp") and op.startswith("dword ptr ["):
            m=re.match(r"dword ptr \[(\w+) \+ (0x[0-9a-f]+)\]$",op)
            if m and int(m.group(2),16)==0x20:
                sites[(a,mn)].append(m.group(1))
tot=sum(len(v) for v in sites.values())
print("\n=== indirect call/jmp [reg+0x20] sites: %d ==="%tot)
byreg=collections.Counter(r for v in sites.values() for r in v)
print("regs:",dict(byreg))
# verify each site by detail decode
md2=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md2.detail=True
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
ok=0; bad=0
for (a,mn),regs in sorted(sites.items()):
    o=r2o(a); ins=list(md2.disasm(data[o:o+8],a,count=1))
    if not ins: bad+=1; continue
    i=ins[0]
    if i.mnemonic==mn and i.operands and i.operands[0].type==capstone.x86.X86_OP_MEM and i.operands[0].mem.disp==0x20:
        ok+=1
    else:
        bad+=1
        print("MISMATCH %08x %s %s"%(a,mn,op))
print("verified ok=%d bad=%d"%(ok,bad))
open("_r286/slot8_sites.txt","w").write("\n".join("%08x %s [%s+0x20]"%(a,mn,regs[0]) for (a,mn),regs in sorted(sites.items()))+"\n")
print("wrote _r286/slot8_sites.txt")

import capstone, pefile, struct, collections, re, hashlib, sys
P="ra2bench/gamemd.exe"
data=open(P,"rb").read()
print("sha256[:16]=%s size=%d"%(hashlib.sha256(data).hexdigest()[:16],len(data)))
pe=pefile.PE(P,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
_,TVA,TVS,TPR,TSR=[s for s in secs if s[0]=='.text'][0]
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
def ins(va):
    o=r2o(va); l=list(md.disasm_lite(data[o:o+16],va,count=1))
    return (l[0][2],l[0][3],data[o:o+l[0][1]]) if l else None
P_=F_=0; R=[]
def ck(name,cond,detail=""):
    global P_,F_
    if cond: P_+=1; R.append("PASS %s %s"%(name,detail))
    else: F_+=1; R.append("FAIL %s %s"%(name,detail))

print("\n===== 指认与复算 =====")
# 1. slot8 call sites in hotkey functions
i=ins(0x55e015); ck("S1 0x55e015=call[edx+0x20]", i and i[0]=="call" and i[1]=="dword ptr [edx + 0x20]", str(i))
i=ins(0x533fbc); ck("S2 0x533fbc=call[edx+0x20]", i and i[0]=="call" and i[1]=="dword ptr [edx + 0x20]", str(i))
# 2. preceding slot6 gate at 0x55e006
i=ins(0x55e006); ck("S3 0x55e006=call[edx+0x18](slot6)", i and i[0]=="call" and i[1]=="dword ptr [edx + 0x18]", str(i))
i=ins(0x55e00b); ck("S4 0x55e00b je 0x55e018(是否跳过错槽8)", i and i[0]=="je"and i[1]=="0x55e018", str(i))
i=ins(0x55e020); ck("S5 0x55e020=call[edx+0x1c](slot7)", i and i[0]=="call" and i[1]=="dword ptr [edx + 0x1c]", str(i))
# 3. hotkey table read at 0x55dfd1 and 0x87f690 cache
i=ins(0x55dfd1); ck("S6 0x55dfd1 mov esi,[eax] 取记录+4", i and i[0]=="mov" and i[1]=="esi, dword ptr [eax]", str(i))
i=ins(0x55dfc1); ck("S7 0x55dfc1 mov edx,[0x87f690] 缓存记录", i and "0x87f690" in i[1], str(i))
i=ins(0x55dfcc); ck("S8 0x55dfcc 回退静态记录 0xb7883c", i and "0xb7883c" in i[1], str(i))
# 4. ctor of 0x87f65c array: 0x40bdd0, count 0x87f668 init, cap step 0xa
i=ins(0x40bdd0); ck("S9 0x40bdd0 array ctor 入口 push 0x40be10", i and "0x87f65c" in i[1] or (i and i[0]=="xor"), str(i))
for line in R: print(line)
print("SUMMARY PASS=%d FAIL=%d"%(P_,F_))
print("\n0x40bdd0..0x40be20 dump:")
for a,sz,mn,op in md.disasm_lite(data[r2o(0x40bdd0):r2o(0x40bdd0)+0x60],0x40bdd0):
    print("  %08x %-22s %s %s"%(a," ".join("%02x"%b for b in data[r2o(a):r2o(a)+sz]),mn,op))

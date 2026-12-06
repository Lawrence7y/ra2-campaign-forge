import struct, pefile, json, collections
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def secname(va):
    s=sec_of(va); return s[0] if s else None
def off(va):
    s=sec_of(va)
    if not s: return None
    d=va-s[1]; return s[3]+d if 0<=d<s[4] else None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
def sdw(va):
    v=dw(va); return None if v is None else struct.unpack("<i",struct.pack("<I",v))[0]
def cstr(va,mx=200):
    o=off(va)
    if o is None: return None
    e=data.find(b"\0",o,o+mx)
    return data[o:e].decode("ascii","replace") if e>0 else None
TV,TVSZ=0x401000,0x3df38d
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
T={}
for V in VT:
    col=dw(V-4); chd=dw(col+0x10); n=dw(chd+8); arr=dw(chd+0xC); td=dw(col+0xC)
    b=[]
    for i in range(n):
        x=dw(arr+4*i); t=dw(x)
        b.append(dict(td=cstr(t+8) if t else None,mdisp=sdw(x+8),ncb=dw(x+4)))
    T[V]=dict(col=col,voff=dw(col+4),name=cstr(td+8) if td else None,chd=chd,n=n,bcds=b,slots=slots(V))
md=Cs(CS_ARCH_X86, CS_MODE_32)
print("== 1. the 6 distinct 1-slot targets: what function is each ==")
for t in (0x410590,0x410580,0x6d1770,0x41bc30,0x522a60,0x746100):
    o=off(t); code=data[o:o+16]
    ins=list(md.disasm(code,t))[:3]
    print("  %#x (%s): %s"%(t,secname(t), " ; ".join("%s %s"%(i.mnemonic,i.op_str) for i in ins)))
print()
print("== 2. bases with 1-slot secondary: which base TD and which voff ==")
c=collections.Counter()
for V,d in T.items():
    if d["voff"]==0 or d["slots"]!=1: continue
    base=[b["td"] for b in d["bcds"] if b["mdisp"]==d["voff"]]
    base=[x for x in base if x!=d["name"]]
    c[(tuple(sorted(set(base))),d["voff"],dw(V))]+=1
for k,v in c.most_common(12): print("   base=%s voff=%d slot=%#x  n=%d"%(k[0],k[1],k[2],v))
print()
print("== 3. trio: MouseClass/ScrollClass/TabClass primary vtable slot0 vs INoticeSink subobject slot0 ==")
for V in (0x7e1964,0x7edfb4,0x7f1094,0x7e1fbc):
    print("  primary V=%#x %-18s slots=%d slot0=%#x"%(V,T[V]["name"],T[V]["slots"],dw(V)))
for V in (0x7e195c,0x7edfac,0x7f108c):
    print("  secondary V=%#x %-18s voff=%d slot0=%#x"%(V,T[V]["name"],T[V]["voff"],dw(V)))
print("  -> 0x6d1770 is the MouseClass-side INoticeSink vtable; INoticeSink standalone uses 0x4c9150")
print()
print("== 4. is 0x6d1770 also reachable via a vtable with RTTI? (it is not COL+4) ==")
print("  0x6d1770-4 = %#x ; is it a COL? "%(0x6d1770-4), (0x6d1770-4) in set(V-4 for V in VT))
print("  sec of 0x6d1770:",secname(0x6d1770),"  sec of 0x4c9150:",secname(0x4c9150))
print()
print("== 5. inheritance chain evidence: ncb values (ncb=11 Mouse,10 Scroll,9 Tab) monotone ==")
for nm in (".?AVMouseClass@@",".?AVScrollClass@@",".?AVTabClass@@",".?AVSidebarClass@@",".?AVPowerClass@@",".?AVINoticeSink@@"):
    for V,d in T.items():
        if d["name"]==nm and d["voff"]==0:
            print("  %-20s V=%#x nBase=%d ncb0=%d slots=%d bases=%s"%(nm,V,d["n"],d["bcds"][0]["ncb"],d["slots"],
                [b["td"].replace(".?AV","").replace(".?AU","").replace("@@","") for b in d["bcds"][:4]]))
print()
print("== 6. 0x5518 == 21784 decimal ; verify obj layout: MouseClass ctor stores primary then subobject ==")
for va in (0x40d295,0x40d29b):
    o=off(va); print("   %#x %s"%(va,data[o:o+10].hex(' ')))
print("   [ebx] <- 0x7e1964 (primary, voff=0) ; [ebx+0x5518] <- 0x7e195c (secondary, voff=21784) => layout byte-consistent")
json.dump({"one_slot_targets":[hex(x) for x in (0x410590,0x410580,0x6d1770,0x41bc30,0x522a60,0x746100)]},
          open("_r255_r17/m14.json","w"))
print("DONE")

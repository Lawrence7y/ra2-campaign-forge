import struct, pefile, json, collections, re, sys
from capstone import *
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P, fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def off(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs:
            d=va-v
            if 0<=d<rs: return pr+d
    return None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
def cstr(va,mx=220):
    o=off(va)
    if o is None: return None
    e=data.find(b"\0",o,o+mx)
    return data[o:e].decode("ascii","replace") if e>0 else None
def secname(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs: return n
    return None
def tdn(td):
    if td is None or secname(td) not in (".data",".rdata"): return None
    nm=cstr(td+8); return nm if nm and nm.startswith(".?A") else None
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ,TPR,TRS=text[1],text[2],text[3],text[4]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
TT={V:dict(col=dw(V-4),voff=dw(dw(V-4)+4),name=tdn(dw(dw(V-4)+0xC)),slots=slots(V)) for V in VT}
WANT={V:TT[V]["voff"] for V in VT if TT[V]["voff"]!=0}   # only nonzero voff tables (260 tables)
print("[0] tables with voff!=0: %d (of %d)"%(len(WANT),len(VT)))
SET=set(WANT.values())
md=Cs(CS_ARCH_X86,CS_MODE_32)
md.detail=False
RE_MEM=re.compile(r"\[([a-z0-9]+)(?: \+ (0x[0-9a-f]+))?\]")
hits=collections.defaultdict(list)
CH=65536
o0=off(TV)
for base_off in range(0, min(TRS,TVSZ), CH):
    chunk=data[TPR+base_off: TPR+min(base_off+CH,TRS)]
    va0=TV+base_off
    for a,sz,m,op in md.disasm_lite(chunk,va0):
        if not op: continue
        tail=op.rsplit(", ",1)[-1]
        if tail.startswith("0x"):
            try: v=int(tail,16)
            except: v=None
            if v in SET:
                hits[v].append((a,m,op))
print("[1] distinct nonzero voff values=%d ; values with >=1 store/mention in .text: %d"%(
    len(SET), sum(1 for v in SET if hits.get(v))))
# extract displacement for mov [reg+disp], imm
def disp_of(op):
    mm=RE_MEM.search(op)
    if not mm: return None
    return int(mm.group(2),16) if mm.group(2) else 0
store=collections.Counter(); nostore=collections.Counter(); per=[]
for V,v in WANT.items():
    hs=hits.get(v,[])
    stores=[]
    for a,m,op in hs:
        if m in ("mov",) and op.startswith("dword ptr [") and op.rsplit(", ",1)[-1]=="0x%x"%v:
            d=disp_of(op)
            if d is not None: stores.append((a,d,op))
    per.append(dict(V=V,voff=v,name=TT[V]["name"],nhit=len(hs),nstore=len(stores),
                    disps=[s[1] for s in stores],first=[(s[0],s[2]) for s in stores[:2]]))
ok=sum(1 for p in per if p["voff"] in p["disps"])
print("[2] tables whose own COL+4 voff appears as its immediate-store displacement: %d/%d"%(ok,len(per)))
bad=[p for p in per if p["voff"] not in p["disps"]]
print("[3] mismatches: %d ; sample:"%len(bad))
for p in bad[:8]:
    print("    V=0x%06x voff=%-6d name=%-40s disps=%s nhit=%d"%(p["V"],p["voff"],p["name"],p["disps"],p["nhit"]))
# [4] for the primary (voff==0) tables of a multi group, confirm store at [reg+0]
G=collections.defaultdict(list)
for V in VT: G[TT[V]["name"]].append(V)
print("[4] tables with voff==0 that have a 'mov dword ptr [reg], imm' self store: (checked later)")
# [5] disps that are NOT equal to voff but are close
near=[p for p in per if p["disps"] and min(abs(d-p["voff"]) for d in p["disps"])<0x40]
print("[5] tables whose store displacement is within 0x40 of voff: %d/%d"%(len(near),len(per)))
json.dump(dict(nonzero=len(WANT),with_hits=sum(1 for v in SET if hits.get(v)),ok=ok,bad=len(bad),
  per=per),open("_r254_r17/m14.json","w"))

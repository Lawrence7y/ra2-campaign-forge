import struct, pefile, json, collections
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P, fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def secname(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs: return n
    return None
def off(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs:
            d=va-v
            if 0<=d<rs and d+4<=len(data): return pr+d
    return None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
def cstr(va,mx=220):
    o=off(va)
    if o is None: return None
    e=data.find(b"\0",o,o+mx)
    return data[o:e].decode("ascii","replace") if e>0 else None
def tdn(td):
    if td is None or secname(td) not in (".data",".rdata"): return None
    nm=cstr(td+8)
    return nm if nm and nm.startswith(".?A") else None
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ=text[1],text[2]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
slots={}
for V in VT:
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    slots[V]=n
COLPOS=set(V-4 for V in VT)
ENDS={V:V+4*slots[V] for V in VT}
print("[1] distinct slot-run end positions: %d (tables %d)"%(len(set(ENDS.values())),len(VT)))
print("[2] ends that ARE a COL position (next table starts immediately): %d"%sum(1 for e in ENDS.values() if e in COLPOS))
print("[3] ends NOT a COL position: %d ; distance to next COL pos dist:"%sum(1 for e in ENDS.values() if e not in COLPOS))
CP=sorted(COLPOS)
import bisect
gaps=collections.Counter()
for V in VT:
    e=ENDS[V]
    i=bisect.bisect_left(CP,e)
    nxt=CP[i] if i<len(CP) else None
    gaps[(None if nxt is None else nxt-e)]+=1
print("    gap dist:",sorted(gaps.items(),key=lambda kv:-kv[1])[:12])
# [4] terminator value semantics
term=collections.Counter()
for V in VT: term[dw(ENDS[V])]+=1
print("[4] terminator dwords: distinct=%d top=%s"%(len(term),[(hex(k) if k is not None else None,n) for k,n in term.most_common(6)]))
print("[4b] terminator==0: %d ; terminator is COL-pointer (in .rdata start of valid col): %d"%(
    term.get(0,0), sum(1 for V in VT if dw(ENDS[V]) in COLADDR) if False else 0))
COLSET=set(dw(p) for p in COLPOS)
print("[4c] terminator==a valid COL struct address: %d"%sum(1 for V in VT if dw(ENDS[V]) in COLSET))
print("[4d] terminator in .text: %d ; in .rdata: %d ; in .data: %d"%(
    sum(1 for V in VT if dw(ENDS[V]) is not None and secname(dw(ENDS[V]))==".text"),
    sum(1 for V in VT if dw(ENDS[V]) is not None and secname(dw(ENDS[V]))==".rdata"),
    sum(1 for V in VT if dw(ENDS[V]) is not None and secname(dw(ENDS[V]))==".data")))
# [5] UnitClass detail
U=0x7f5c70; e=ENDS[U]
print("[5] UnitClass end=0x%x term=0x%x ; next COL pos=0x%x ; next table V=0x%x"%(
    e,dw(e),CP[bisect.bisect_left(CP,e)],CP[bisect.bisect_left(CP,e)]+4))
print("    bytes at end..end+16:",[hex(dw(e+4*i) or 0) for i in range(4)])
# [6] verify no overlap: sum slots == number of .text-dword positions covered, and no double counting
covered=set()
dup=0
for V in VT:
    for i in range(slots[V]):
        a=V+4*i
        if a in covered: dup+=1
        covered.add(a)
print("[6] slot positions covered=%d ; duplicates=%d ; sum slots=%d"%(len(covered),dup,sum(slots.values())))
json.dump(dict(ends_distinct=len(set(ENDS.values())),ends_col=sum(1 for x in ENDS.values() if x in COLPOS),
               gap=[[str(k),v] for k,v in gaps.items()],
               term_top=[[hex(k) if k is not None else None,n] for k,n in term.most_common(8)],
               term_zero=term.get(0,0),term_col=sum(1 for V in VT if dw(ENDS[V]) in COLSET),
               covered=len(covered),dup=dup),open("_r254_r17/m8.json","w"))

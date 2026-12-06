import struct, pefile, json, collections, bisect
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
            if 0<=d<rs: return pr+d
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
    nm=cstr(td+8); return nm if nm and nm.startswith(".?A") else None
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ=text[1],text[2]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
TT={V:dict(col=dw(V-4),voff=dw(dw(V-4)+4),name=tdn(dw(dw(V-4)+0xC)),slots=slots(V)) for V in VT}
CP=sorted(V-4 for V in VT); CPs=set(CP)
END={V:V+4*TT[V]["slots"] for V in VT}
# gap content classification
cls=collections.Counter(); details=[]
for V in VT:
    e=END[V]; t=dw(e)
    i=bisect.bisect_left(CP,e); nxt=CP[i] if i<len(CP) else None
    if nxt is None: cls['beyond-last-COL']+=1; continue
    gap=nxt-e
    if gap==0: cls["next-COL-immediately"]+=1; continue
    n=gap//4
    ws=[dw(e+4*k) for k in range(n)]
    if all(w==0 for w in ws): cls["zeros"]+=1; k="zeros"
    elif all(secname(w)==".text" for w in ws if w): cls["text-ptrs"]+=1; k="text-ptrs"
    elif t==0: cls["zero-then-mixed"]+=1; k="zero-then-mixed"
    else: cls["mixed/other"]+=1; k="mixed/other"
    if len(details)<10 or k=="text-ptrs": details.append((hex(V),TT[V]["name"],TT[V]["slots"],gap,[hex(w) if w is not None else None for w in ws[:6]],k))
print("[1] terminator gap classification:",dict(cls))
print("[2] non-zero-gap samples:")
seen=set()
for d in details:
    if d[5] in seen and len(seen)>3: continue
    seen.add(d[5]); print("    ",d)
# 1-slot secondary tables
one=[V for V in VT if TT[V]["slots"]==1]
print("[3] 1-slot tables=%d ; voff dist=%s ; slot0 dist=%s"%(len(one),
   dict(collections.Counter(TT[V]["voff"] for V in one)),
   [(hex(k),v) for k,v in collections.Counter(dw(V) for V in one).most_common(6)]))
print("[4] 1-slot tables by voff: nbase/basearr groups=%d"%len(set(dw(dw(dw(V-4)+0x10)+8) for V in one)))
# does every multi group's primary (voff==0) table sit LAST in memory?
G=collections.defaultdict(list)
for V in VT: G[TT[V]["name"]].append(V)
last0=0; tot=0
for nm,g in G.items():
    if len(g)<2: continue
    tot+=1
    g=sorted(g)
    if TT[g[-1]]["voff"]==0: last0+=1
print("[5] multi groups=%d ; memory-last table has voff==0: %d"%(tot,last0))
# ordering inside a group: is voff descending with address?
desc=asc=other=0
for nm,g in G.items():
    if len(g)<2: continue
    g=sorted(g); offs=[TT[V]["voff"] for V in g]
    if offs==sorted(offs,reverse=True): desc+=1
    elif offs==sorted(offs): asc+=1
    else: other+=1
print("[6] group voff order vs address: descending=%d ascending=%d other=%d"%(desc,asc,other))
json.dump(dict(gap=dict(cls),one=len(one),
  one_voff=dict(collections.Counter(TT[V]["voff"] for V in one)),
  one_slot0=[[hex(k),v] for k,v in collections.Counter(dw(V) for V in one).most_common(8)],
  last0=last0,groups=tot,desc=desc,asc=asc,other=other),
  open("_r254_r17/m21.json","w"))

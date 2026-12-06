import struct, pefile, json, collections, hashlib
P="ra2bench/gamemd.exe"
data=open(P,"rb").read()
pe=pefile.PE(P, fast_load=True)
base=pe.OPTIONAL_HEADER.ImageBase
secs=[]
for s in pe.sections:
    n=s.Name.rstrip(b"\0").decode(errors="replace")
    secs.append((n, base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData))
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
    o=off(va)
    return None if o is None else struct.unpack("<I",data[o:o+4])[0]
def cstr(va, maxn=200):
    o=off(va)
    if o is None: return None
    e=data.find(b"\0",o,o+maxn)
    if e<0: return None
    try: return data[o:e].decode("ascii")
    except: return None
text=[s for s in secs if s[0]==".text"][0]
TV,TVSZ=text[1],text[2]
def is_text(va): return TV<=va<TV+TVSZ and secname(va)==".text"

# 1) vtable list + slot counts from R253 lawA (re-derive independently)
ext=json.load(open("_r253_r17/m/extent.json"))
lawA=ext["lawA"]; VT=[int(k,16) for k in lawA]
VT.sort()
slots={}
for V in VT:
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not is_text(w): break
        n+=1
    slots[V]=n
assert len(VT)==1214, len(VT)
tot=sum(slots.values())
assert tot==14044, tot
assert slots[0x7f5c70]==344, slots[0x7f5c70]
print("[A] vtables=%d sum_slots=%d max=%d(all-zero:%d) zero-slot-tables=%d"%(len(VT),tot,max(slots.values()),sum(1 for v in slots.values() if v==0),sum(1 for v in slots.values() if v==0)))

# 2) COL decode
def decode_col(V):
    col=dw(V-4)
    if col is None: return None
    sig=dw(col); off1=dw(col+4); cd=dw(col+8)
    td=dw(col+0xC); cd2=dw(col+0x10)
    return dict(col=col,sig=sig,off1=off1,cd=cd,td=td,pgc=cd2)

cand_forms=collections.Counter()
rows=[]
for V in VT:
    d=decode_col(V)
    if d is None: rows.append((V,None,None)); cand_forms["col_null"]+=1; continue
    # try td at +0xC first, then +0x4 (3-field VC6 variant)
    name=None; used=None
    for tdo,label in ((0xC,"td@+0xC"),):
        td=dw(d["col"]+tdo)
        if td is None: continue
        sn=secname(td)
        if sn not in (".data",".rdata"): continue
        nm=cstr(td+8)
        if nm and nm.startswith(".?A"):
            name=nm; used=label; break
    rows.append((V,d,name,used if name else None))
ok=[r for r in rows if r[2]]
print("[B] COL resolvable=%d/%d  td-form=%s"%(len(ok),len(VT),dict(collections.Counter(r[3] for r in ok))))
print("[B2] COL section dist:", dict(collections.Counter(secname(r[1]["col"]) for r in rows if r[1])))

# 3) name prefix classes
pref=collections.Counter()
for V,d,nm,u in ok:
    pref[nm[:5]]+=1
print("[C] name-prefix:", dict(pref))
names=[r[2] for r in ok]
print("[C2] distinct names=%d  dup-names=%d"%(len(set(names)), len(names)-len(set(names))))
dups=collections.Counter(names)
print("[C3] top dup:", dups.most_common(5))

# 4) PA->name index for code pointers
paname={}
for V,d,nm,u in ok:
    for i in range(slots[V]): paname[dw(V+4*i)]=nm
print("[D] distinct PA with known class=%d"%len(paname))

# 5) cross-check: does a named target appear as its own class's slot? self-slot census
selfhit=0; selfmiss=0; selfmiss_ex=[]
for V,d,nm,u in ok:
    mine=set(dw(V+4*i) for i in range(slots[V]))
    # find any PA in paname whose name==nm and PA in mine  -> trivially true by construction; instead check: targets named nm that exist globally but not in mine
    global_nm=set(pa for pa,n in paname.items() if n==nm)
    ext_nm=global_nm-mine
    if ext_nm: selfhit+=1
    else: selfmiss+=1
print("[E] tables whose class name also claims PAs outside own table: %d ; not: %d"%(selfhit,selfmiss))

# 6) slot content coverage: code ptr slots that map to a known class
covered=0; total=0; txtonly=0
for V in VT:
    for i in range(slots[V]):
        pa=dw(V+4*i); total+=1
        if pa in paname: covered+=1
print("[F] slots total=%d covered_by_named_pa=%d (%.2f%%)"%(total,covered,100.0*covered/total))

# 7) UnitClass 344 table slot0..7
U=0x7f5c70
ud=decode_col(U)
print("[G] UnitClass vt=0x%x col=0x%x name=%s slots=%d"%(U,ud["col"],cstr(dw(ud["col"]+0xC)+8),slots[U]))
for i in range(8):
    pa=dw(U+4*i)
    print("    slot%-2d pa=0x%x %s"%(i,pa,paname.get(pa,"?")))

out=dict(vtables=len(VT),sum_slots=tot,max_slots=max(slots.values()),
         col_ok=len(ok),td_form=dict(collections.Counter(r[3] for r in ok)),
         prefix=dict(pref),distinct_names=len(set(names)),dup=len(names)-len(set(names)),
         pa_index=len(paname),slot_total=total,slot_covered=covered,
         self_extra=selfhit,self_none=selfmiss,
         rows=[[hex(r[0]),hex(r[1]["col"]) if r[1] else None,(hex(r[1]["td"]) if r[1] else None),r[2]] for r in rows],
         slots={hex(k):v for k,v in slots.items()})
json.dump(out,open("_r254_r17/m1.json","w"))
print("sha256(src)=%s bytes=%d"%(hashlib.sha256(data).hexdigest(),len(data)))

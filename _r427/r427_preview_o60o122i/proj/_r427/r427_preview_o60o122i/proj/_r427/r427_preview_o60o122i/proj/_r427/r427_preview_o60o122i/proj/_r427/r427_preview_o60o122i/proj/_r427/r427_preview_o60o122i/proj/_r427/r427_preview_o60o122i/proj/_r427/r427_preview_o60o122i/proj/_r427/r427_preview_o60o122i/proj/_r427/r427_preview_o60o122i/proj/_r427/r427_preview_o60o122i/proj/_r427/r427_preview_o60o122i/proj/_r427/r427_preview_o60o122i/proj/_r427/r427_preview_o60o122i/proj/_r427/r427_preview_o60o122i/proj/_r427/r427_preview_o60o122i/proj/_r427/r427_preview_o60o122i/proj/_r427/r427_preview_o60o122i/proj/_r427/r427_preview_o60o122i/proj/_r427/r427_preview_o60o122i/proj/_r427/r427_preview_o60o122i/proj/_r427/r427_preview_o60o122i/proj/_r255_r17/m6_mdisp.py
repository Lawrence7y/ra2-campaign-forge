import struct, pefile, json, collections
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
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ=text[1],text[2]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
rows=[]
bad=[]
for V in VT:
    col=dw(V-4); voff=dw(col+4); chd=dw(col+0x10); n=dw(chd+8); arr=dw(chd+0xC)
    bcds=[]
    for i in range(n):
        b=arr+4*i
        td=dw(b); mdisp=sdw(b+8); pdisp=sdw(b+0xC); vdisp=sdw(b+0x10)
        bcds.append((cstr(td+8) if td else None, mdisp, pdisp, vdisp, dw(b+4)))
    md=[x[1] for x in bcds]
    rows.append((V,col,voff,n,md,bcds))
    if voff not in md: bad.append((V,col,voff,n,md[:6]))
print("tables:",len(rows))
print("== T1: COL+4 (voff) is among its own CHD mdisp list? ==")
print("  satisfied:", sum(1 for r in rows if r[2] in r[4]), "of", len(rows))
print("  violations:", len(bad))
for b in bad[:10]: print("   V=%#x col=%#x voff=%d nBase=%d md=%s"%b)
print()
print("== T2: negative controls ==")
import random
random.seed(7)
allmd=set()
for r in rows: allmd.update(r[4])
# control A: voff replaced by mdisp of a random other class
other=[r for r in rows]
miss=0
for r in rows:
    pick=random.choice(other)
    cand=pick[4][-1]
    if cand not in r[4]: miss+=1
print("  controlA (random other class's last mdisp in own md): mismatch %d/%d = %.1f%%"%(miss,len(rows),100.0*miss/len(rows)))
# control B: use voff+4
mm=sum(1 for r in rows if (r[2]+4) in r[4])
print("  controlB (voff+4 in own md): %d/%d"%(mm,len(rows)))
# control C: use voff-4
mm=sum(1 for r in rows if r[2]-4 in r[4])
print("  controlC (voff-4 in own md): %d/%d"%(mm,len(rows)))
print()
print("== T3: is voff equal to mdisp of the BCD whose TD name equals a base that has its own vtable? ==")
# For tables with voff!=0 collect which BCD index matches
idx=collections.Counter(); detail=[]
for V,col,voff,n,md,bcds in rows:
    if voff==0: continue
    ii=[i for i,m in enumerate(md) if m==voff]
    idx[tuple(ii)]+=1
    if V in (0x7e195c,0x7edfac,0x7f108c): detail.append((V,ii,[bcds[i][0] for i in ii]))
print("  voff!=0 tables:", sum(1 for r in rows if r[2]!=0))
for k,v in idx.most_common(10): print("   BCD idx %s -> %d tables"%(k,v))
for d in detail: print("   trio:",hex(d[0]),"idx",d[1],d[2])
print()
print("== T4: for the trio, the matched BCD is VINoticeSink with mdisp 21784 — is the vtable's slot count consistent? ==")
for V,col,voff,n,md,bcds in rows:
    if V in (0x7e195c,0x7edfac,0x7f108c):
        print("  V=%#x slots=%d voff=%d matchedTDs=%s"%(V,slots(V),voff,[b[0] for b in bcds if b[1]==voff]))
print()
print("== T5: all 260 voff!=0 tables grouped by (voff, matched base TD names) ==")
g=collections.Counter()
for V,col,voff,n,md,bcds in rows:
    if voff==0: continue
    nm=tuple(sorted(b[0] for b in bcds if b[1]==voff))
    g[(voff,nm)]+=1
print("  distinct (voff,TDset) groups:",len(g))
for (voff,nm),c in g.most_common(12): print("   voff=%d n=%d TDs=%s"%(voff,c,nm[:4]))
out={"t1_ok":sum(1 for r in rows if r[2] in r[4]),"t1_total":len(rows),"violations":[[hex(b[0]),b[2]] for b in bad],
     "controlA_mismatch":miss,"voff_nonzero":sum(1 for r in rows if r[2]!=0),
     "groups":[[k[0],list(k[1]),v] for k,v in g.most_common()]}
json.dump(out,open("_r255_r17/m6.json","w"),indent=1)
print("DONE")

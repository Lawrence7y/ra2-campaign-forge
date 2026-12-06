import struct, pefile, json, collections, random, hashlib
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
# negative control 1: TD section restriction to .rdata
n_r=sum(1 for V in VT if tdn(dw(dw(V-4)+0xC)) is not None and secname(dw(dw(V-4)+0xC))==".rdata")
print("[N1] tables whose TD would resolve if TD restricted to .rdata: %d (must be 0)"%n_r)
# negative control 2: take COL from V+0x14 instead of V-4 (R253 F58 claim about offset)
via14=sum(1 for V in VT if tdn(dw(dw(V+0x14)+0xC))==tdn(dw(dw(V-4)+0xC)))
print("[N2] COL via dw(V+0x14) yields same name as dw(V-4): %d/%d"%(via14,len(VT)))
# negative control 3: A6 +1 slots
CP=sorted(V-4 for V in VT)
import bisect
def nextcol_cnt(delta):
    c=0
    for V in VT:
        n=0
        while True:
            w=dw(V+4*n)
            if w is None or not (TV<=w<TV+TVSZ): break
            n+=1
        e=V+4*(n+delta)
        if dw(e) in set(dw(p) for p in CP): c+=1
    return c
print("[N3] terminator==some COL address: delta=0 -> %d ; delta=+1 -> %d ; delta=-1 -> %d"%(nextcol_cnt(0),nextcol_cnt(1),nextcol_cnt(-1)))
# negative control 4: random 4-byte aligned .rdata positions as fake vtables, count how many have >=7 consecutive .text dwords
random.seed(77)
rd=[s for s in secs if s[0]==".rdata"][0]
fake=0; tot=0
for _ in range(3000):
    va=rd[1]+random.randrange(0,(rd[4]//4)-1)*4
    n=0
    while True:
        w=dw(va+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
        if n>=7: break
    tot+=1
    if n>=7: fake+=1
print("[N4] 3000 random .rdata positions reaching >=7 consecutive .text dwords: %d (%.2f%%)"%(fake,100.0*fake/tot))
# negative control 5: 24-dword blind window false positives for one slot function (R253 claim)
target=dw(0x7f7a6c)  # UDP slot0
hits=0
for V in VT:
    for i in range(24):
        w=dw(V+4*i)
        if w==target: hits+=1
print("[N5] occurrences of UDP slot0 fn in 24-dword blind windows: %d ; true table count=%d"%(
    hits, sum(1 for V in VT if V==0x7f7a6c)))
# negative control 6: shuffled voff for A10
print("[N6] sha256=%s bytes=%d"%(hashlib.sha256(data).hexdigest(),len(data)))
json.dump(dict(n1=n_r,n2=via14,n2tot=len(VT),n3=nextcol_cnt(0),n3p1=nextcol_cnt(1),n3m1=nextcol_cnt(-1),
  n4=fake,n4tot=tot,n5=hits),open("_r254_r17/m35.json","w"))

import struct, pefile, json, collections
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
def secname(va):
    for n,v,vs,pr,rs in secs:
        if v<=va<v+vs: return n
    return None
text=[s for s in secs if s[0]==".text"][0]; TV,TVSZ,TPR,TRS=text[1],text[2],text[3],text[4]
tbytes=data[TPR:TPR+TRS]
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
CP=set(V-4 for V in VT)
print("== sections ==")
for s in secs: print(s[0], hex(s[1]), hex(s[2]), "raw", hex(s[4]))
# region 0x80f200..0x80f900 dwords
print("== dword dump 0x80f200..0x80f320 ==")
for va in range(0x80f200,0x80f320,4):
    w=dw(va); print(hex(va), hex(w) if w is not None else None, secname(va), "isCOL" if va in CP else "")
print("== find non-RTTI tables: dwords in .rdata pointing into .text, grouped ==")
rd=[s for s in secs if s[0]==".rdata"][0]
RV,RVS,RPR,RRS=rd[1],rd[2],rd[3],rd[4]
def istext(x): return TV<=x<TV+TVSZ
# walk runs of text-pointers anywhere in .rdata, excluding those covered by known vtables
covered=set()
for V in VT:
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not istext(w): break
        covered.add(V+4*n); n+=1
runs=[];i=0
lo=RV; hi=RV+ (RPR-0)  # use virtual range
# iterate over .rdata bytes by VA using off()
va=RV; cur=None
while va<RV+RVS:
    w=dw(va)
    if w is not None and istext(w):
        if cur is None: cur=[va,va+4,1]
        else: cur[1]=va+4; cur[2]+=1
    else:
        if cur: runs.append(cur); cur=None
    va+=4
if cur: runs.append(cur)
mapped=sum(1 for a,b,n in runs if any(x in covered for x in range(a,b,4)))
intab=0
print("total textptr runs", len(runs))
nonrt=[]
for a,b,n in runs:
    if n>=3:
        if all((x in covered) for x in range(a,b,4)):
            intab+=1
        else:
            nonrt.append((a,n))
print("runs len>=3:", sum(1 for a,b,n in runs if n>=3), "fully inside known vtables:", intab, "non-RTTI:", len(nonrt))
for a,n in nonrt:
    tg=[dw(a+4*k) for k in range(n)]
    print(hex(a), "len", n, "first", hex(tg[0]), "last", hex(tg[-1]), "min", hex(min(tg)), "max", hex(max(tg)), "uniq", len(set(tg)))
# refs from .text raw scan
print("== raw imm32 refs from .text to region 0x80f000..0x80fa00 ==")
cnt=collections.Counter()
for target in range(0x80f000,0x80fa00,4):
    pat=struct.pack("<I",target); k=0
    while True:
        p=tbytes.find(pat,k)
        if p<0: break
        cnt[(target,p)]+=1; k=p+1
print("total raw occurrences:", sum(cnt.values()), "distinct targets:", len(set(t for t,p in cnt)))
for (t,p),c in sorted(cnt.items())[:40]:
    print(hex(t), "at text+%#x"%p, "va", hex(TV+p), c)
